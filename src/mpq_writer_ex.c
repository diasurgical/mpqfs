/*
 * mpqfs — Minimal MPQ v1 archive reader/writer
 * SPDX-License-Identifier: MIT
 *
 * Extended writer: choice of compression per file, for packing archives
 * that are distributed rather than rewritten (e.g. mod archives).
 *
 * This file is only built with MPQFS_WRITER_EX=ON, so engines that just
 * write save games (mpqfs_writer_add_file) do not pay for it.
 *
 * Compression:
 *   - No methods: the file is stored raw, readable by any MPQ reader.
 *   - PKWARE only: MPQ_FILE_IMPLODE, as used by the original Diablo
 *     archives.
 *   - Anything else: MPQ_FILE_COMPRESS, where each sector carries a
 *     method byte, so every sector gets whichever allowed method is
 *     smallest for it.
 *   In all cases a sector that does not shrink is stored raw, and a file
 *   where no sector shrinks is stored without an offset table.
 *
 * PKWARE output uses an optimal parse: the DCL format codes lengths,
 * distances and literals with fixed tables, so the exact cost of every
 * choice is known up front, and a shortest path over the sector gives
 * the smallest stream the format allows.  All six stream variants
 * (binary/ASCII literals, 1/2/4 KiB dictionary) are costed in the same
 * pass and the smallest is emitted.
 */
#include "mpq_writer.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "mpq_archive.h"
#include "mpq_implode.h"
#include "mpq_platform.h"
#include "mpqfs/mpqfs.h"

#if defined(MPQFS_HAS_ZLIB) && MPQFS_HAS_ZLIB
#include <zlib.h>
#endif
#if defined(MPQFS_HAS_BZIP2) && MPQFS_HAS_BZIP2
#include <bzlib.h>
#endif

/* Largest sector size accepted by mpqfs_writer_set_sector_size_shift():
 * 512 << 10 = 512 KiB.  The reader keeps one sector in memory per open
 * stream, so very large sectors cost memory on every read. */
#define MPQFS_MAX_SECTOR_SHIFT 10

#define PK_VARIANTS 6 /* {binary, ASCII} x {1024, 2048, 4096} dictionary */
#define PK_WINDOW 4096
#define PK_SENTINEL_BITS (1 + 7 + 8) /* flag + length code 15 + 8 extra bits */

/* -----------------------------------------------------------------------
 * Optimal PKWARE DCL implode
 * ----------------------------------------------------------------------- */

typedef struct pk_choice {
	uint16_t len;  /* 1 = literal, otherwise the match length */
	uint16_t dist; /* 0-based match distance                 */
} pk_choice_t;

typedef struct pk_segment {
	uint32_t len;  /* longest length reachable at this distance */
	uint32_t dist; /* 0-based distance                          */
} pk_segment_t;

typedef struct pk_work {
	uint32_t capacity;   /* sector size the buffers were sized for     */
	uint32_t *cost;      /* [PK_VARIANTS][capacity + 1] bits to the end */
	pk_choice_t *choice; /* [PK_VARIANTS][capacity]                    */
	int32_t *prev;       /* [capacity] previous position with same pair */
	int32_t *head;       /* [65536] latest position per byte pair      */
	pk_segment_t segs[PK_MAX_MATCH];
	uint8_t lenCost[PK_MAX_MATCH + 1];
} pk_work_t;

static void PkWorkFree(pk_work_t *w)
{
	if (!w)
		return;
	free(w->cost);
	free(w->choice);
	free(w->prev);
	free(w->head);
	free(w);
}

static pk_work_t *PkWorkCreate(uint32_t capacity)
{
	pk_work_t *w = (pk_work_t *)calloc(1, sizeof(*w));
	if (!w)
		return NULL;
	w->capacity = capacity;
	w->cost = (uint32_t *)malloc((size_t)PK_VARIANTS * (capacity + 1) * sizeof(uint32_t));
	w->choice = (pk_choice_t *)malloc((size_t)PK_VARIANTS * capacity * sizeof(pk_choice_t));
	w->prev = (int32_t *)malloc((size_t)capacity * sizeof(int32_t));
	w->head = (int32_t *)malloc((size_t)65536 * sizeof(int32_t));
	if (!w->cost || !w->choice || !w->prev || !w->head) {
		PkWorkFree(w);
		return NULL;
	}
	for (uint32_t i = 0; i < 65536; i++)
		w->head[i] = -1;
	for (uint32_t len = PK_MIN_MATCH; len <= PK_MAX_MATCH; len++) {
		int idx = pk_encode_length_index(len);
		w->lenCost[len] = (uint8_t)(pk_len_bits[idx] + pk_ex_len_bits[idx]);
	}
	return w;
}

/* Variant v: literals are ASCII-coded for v >= 3, dictionary bits 4 + v % 3. */
static int PkVariantAscii(int v) { return v >= 3; }
static int PkVariantDictBits(int v) { return 4 + v % 3; }

static uint32_t PkLiteralCost(int ascii, uint8_t ch)
{
	return 1U + (ascii ? pk_ascii_bits[ch] : 8U);
}

/* Compress |src| into |dst| (capacity *dstSize).  Returns PK_ERR_OUTPUT if
 * the result does not fit, which callers treat as "store raw". */
static int PkImplodeOptimal(pk_work_t *w, const uint8_t *src, uint32_t n,
    uint8_t *dst, size_t *dstSize)
{
	if (n == 0 || n > w->capacity)
		return PK_ERR_INPUT;

	uint32_t *cost[PK_VARIANTS];
	pk_choice_t *choice[PK_VARIANTS];
	for (int v = 0; v < PK_VARIANTS; v++) {
		cost[v] = w->cost + (size_t)v * (w->capacity + 1);
		choice[v] = w->choice + (size_t)v * w->capacity;
		cost[v][n] = 0;
	}

	/* Chain every position to the previous one starting with the same two
	 * bytes, so candidates are visited nearest (cheapest) first. */
	for (uint32_t j = 0; j + 1 < n; j++) {
		uint32_t key = (uint32_t)src[j] | ((uint32_t)src[j + 1] << 8);
		w->prev[j] = w->head[key];
		w->head[key] = (int32_t)j;
	}
	for (uint32_t j = 0; j + 1 < n; j++)
		w->head[(uint32_t)src[j] | ((uint32_t)src[j + 1] << 8)] = -1;

	for (uint32_t i = n; i-- > 0;) {
		uint32_t maxLen = n - i < PK_MAX_MATCH ? n - i : PK_MAX_MATCH;

		/* Distance codes never get cheaper further back, so for each length
		 * the nearest match reaching it is the best one.  Walk the chain
		 * nearest first and record each distance that reaches further than
		 * all nearer ones. */
		uint32_t segCount = 0;
		uint32_t covered = 1;
		if (maxLen >= PK_MIN_MATCH) {
			for (int32_t p = w->prev[i]; p >= 0 && i - (uint32_t)p <= PK_WINDOW; p = w->prev[p]) {
				const uint8_t *cand = src + p;
				const uint8_t *cur = src + i;
				if (cand[covered] != cur[covered])
					continue;
				uint32_t m = PK_MIN_MATCH;
				while (m < maxLen && cand[m] == cur[m])
					m++;
				if (m <= covered)
					continue;
				w->segs[segCount].len = m;
				w->segs[segCount].dist = i - (uint32_t)p - 1;
				segCount++;
				covered = m;
				if (m == maxLen)
					break;
			}
		}

		for (int v = 0; v < PK_VARIANTS; v++) {
			int dictBits = PkVariantDictBits(v);
			uint32_t limit = 64U << dictBits; /* 6-bit index + dictBits low bits */
			uint32_t best = PkLiteralCost(PkVariantAscii(v), src[i]) + cost[v][i + 1];
			pk_choice_t bestChoice = { 1, 0 };

			uint32_t lo = PK_MIN_MATCH;
			for (uint32_t s = 0; s < segCount; s++) {
				uint32_t dist = w->segs[s].dist;
				if (dist >= limit)
					break;
				uint32_t hi = w->segs[s].len;
				uint32_t farCost = 1U + pk_dist_bits[dist >> dictBits] + (uint32_t)dictBits;
				for (uint32_t len = lo; len <= hi; len++) {
					uint32_t c;
					if (len == 2) {
						/* Length 2 only has 2 low distance bits. */
						if (dist >= 256)
							continue;
						c = 1U + pk_dist_bits[dist >> 2] + 2U;
					} else {
						c = farCost;
					}
					c += w->lenCost[len] + cost[v][i + len];
					if (c < best) {
						best = c;
						bestChoice.len = (uint16_t)len;
						bestChoice.dist = (uint16_t)dist;
					}
				}
				lo = hi + 1;
			}

			cost[v][i] = best;
			choice[v][i] = bestChoice;
		}
	}

	int bestV = 0;
	for (int v = 1; v < PK_VARIANTS; v++) {
		if (cost[v][0] < cost[bestV][0])
			bestV = v;
	}

	size_t total = 2 + ((size_t)cost[bestV][0] + PK_SENTINEL_BITS + 7) / 8;
	if (total > *dstSize)
		return PK_ERR_OUTPUT;

	int ascii = PkVariantAscii(bestV);
	int dictBits = PkVariantDictBits(bestV);
	pk_bitwriter_t bw;
	pk_bw_init(&bw, dst, *dstSize);
	dst[0] = (uint8_t)ascii;
	dst[1] = (uint8_t)dictBits;
	bw.pos = 2;

	for (uint32_t pos = 0; pos < n;) {
		pk_choice_t ch = choice[bestV][pos];
		if (ch.len < PK_MIN_MATCH) {
			if (pk_bw_write(&bw, 1, 0) != 0)
				return PK_ERR_OUTPUT;
			if (ascii) {
				if (pk_bw_write(&bw, pk_ascii_bits[src[pos]], pk_ascii_code[src[pos]]) != 0)
					return PK_ERR_OUTPUT;
			} else if (pk_bw_write(&bw, 8, src[pos]) != 0) {
				return PK_ERR_OUTPUT;
			}
			pos++;
		} else {
			if (pk_bw_write(&bw, 1, 1) != 0
			    || pk_write_length(&bw, ch.len) != 0
			    || pk_write_distance(&bw, ch.dist, ch.len, dictBits) != 0)
				return PK_ERR_OUTPUT;
			pos += ch.len;
		}
	}

	if (pk_bw_write(&bw, 1, 1) != 0
	    || pk_bw_write(&bw, pk_len_bits[15], pk_len_code[15]) != 0
	    || pk_bw_write(&bw, (int)pk_ex_len_bits[15], 0xFF) != 0
	    || pk_bw_finish(&bw) != 0)
		return PK_ERR_OUTPUT;

	*dstSize = bw.pos;
	return PK_OK;
}

/* -----------------------------------------------------------------------
 * Sector encoders for MPQ_FILE_COMPRESS.  Each writes the method byte and
 * the payload, and returns the total size, or 0 if it did not fit in
 * |cap| bytes.
 * ----------------------------------------------------------------------- */

static size_t EncodePkware(pk_work_t *w, const uint8_t *src, uint32_t n,
    uint8_t *dst, size_t cap, int withMethodByte)
{
	size_t prefix = withMethodByte ? 1 : 0;
	if (cap <= prefix)
		return 0;
	size_t size = cap - prefix;
	if (PkImplodeOptimal(w, src, n, dst + prefix, &size) != PK_OK)
		return 0;
	if (withMethodByte)
		dst[0] = MPQ_COMP_PKWARE;
	return size + prefix;
}

#if defined(MPQFS_HAS_ZLIB) && MPQFS_HAS_ZLIB
static size_t EncodeZlib(const uint8_t *src, uint32_t n, uint8_t *dst, size_t cap)
{
	if (cap <= 1)
		return 0;
	uLongf size = (uLongf)(cap - 1);
	if (compress2(dst + 1, &size, src, (uLong)n, Z_BEST_COMPRESSION) != Z_OK)
		return 0;
	dst[0] = MPQ_COMP_ZLIB;
	return (size_t)size + 1;
}
#endif

#if defined(MPQFS_HAS_BZIP2) && MPQFS_HAS_BZIP2
static size_t EncodeBzip2(const uint8_t *src, uint32_t n, uint8_t *dst, size_t cap)
{
	if (cap <= 1)
		return 0;
	unsigned int size = (unsigned int)(cap - 1);
	if (BZ2_bzBuffToBuffCompress((char *)dst + 1, &size, (char *)src, (unsigned int)n, 9, 0, 0) != BZ_OK)
		return 0;
	dst[0] = MPQ_COMP_BZIP2;
	return (size_t)size + 1;
}
#endif

static unsigned SupportedMethods(void)
{
	unsigned methods = MPQFS_COMPRESS_PKWARE;
#if defined(MPQFS_HAS_ZLIB) && MPQFS_HAS_ZLIB
	methods |= MPQFS_COMPRESS_ZLIB;
#endif
#if defined(MPQFS_HAS_BZIP2) && MPQFS_HAS_BZIP2
	methods |= MPQFS_COMPRESS_BZIP2;
#endif
	return methods;
}

/* -----------------------------------------------------------------------
 * File encoder (mpq_writer_encode_fn)
 * ----------------------------------------------------------------------- */

static mpqfs_error_code MpqPackAndWriteFile(
    const mpqfs_io_t *io, void *ds,
    const uint8_t *fileData, uint32_t fileSize,
    uint16_t sectorSizeShift,
    uint32_t fileOffset,
    mpqfs_writer_file_t *entry,
    unsigned methods)
{
	entry->file_size = fileSize;
	entry->offset = fileOffset;
	entry->compressed_size = 0;
	entry->flags = MPQ_FILE_EXISTS;

	if (fileSize == 0)
		return MPQFS_OK;

	uint32_t sectorSize = 512U << sectorSizeShift;
	uint32_t sectorCount = (fileSize + sectorSize - 1) / sectorSize;
	uint32_t offsetTableBytes = (sectorCount + 1) * 4;
	/* Implode alone keeps the original Diablo layout (no method byte). */
	int multi = methods != MPQFS_COMPRESS_PKWARE;

	uint8_t *buf = NULL;
	uint8_t *tmp = NULL;
	pk_work_t *work = NULL;
	int anyCompressed = 0;
	mpqfs_error_code rc = MPQFS_OK;

	if (methods != 0) {
		/* Every sector is at most its raw size, so this always suffices. */
		buf = (uint8_t *)malloc((size_t)offsetTableBytes + fileSize);
		tmp = (uint8_t *)malloc(sectorSize);
		if (methods & MPQFS_COMPRESS_PKWARE)
			work = PkWorkCreate(sectorSize);
		if (!buf || !tmp || ((methods & MPQFS_COMPRESS_PKWARE) && !work)) {
			rc = MPQFS_ERR_OUT_OF_MEMORY;
			goto done;
		}

		uint32_t cursor = offsetTableBytes;
		for (uint32_t s = 0; s < sectorCount; s++) {
			const uint8_t *src = fileData + (size_t)s * sectorSize;
			uint32_t n = fileSize - s * sectorSize;
			if (n > sectorSize)
				n = sectorSize;

			mpqfs_write_le32(buf + (size_t)s * 4, cursor);

			/* A payload must be strictly smaller than the sector, since a
			 * payload of exactly the sector size means "stored raw". */
			uint8_t *out = buf + cursor;
			size_t best = n;
			size_t size;
			if (methods & MPQFS_COMPRESS_PKWARE) {
				size = EncodePkware(work, src, n, tmp, best - 1, multi);
				if (size != 0) {
					memcpy(out, tmp, size);
					best = size;
				}
			}
#if defined(MPQFS_HAS_ZLIB) && MPQFS_HAS_ZLIB
			if ((methods & MPQFS_COMPRESS_ZLIB) && best > 1) {
				size = EncodeZlib(src, n, tmp, best - 1);
				if (size != 0) {
					memcpy(out, tmp, size);
					best = size;
				}
			}
#endif
#if defined(MPQFS_HAS_BZIP2) && MPQFS_HAS_BZIP2
			if ((methods & MPQFS_COMPRESS_BZIP2) && best > 1) {
				size = EncodeBzip2(src, n, tmp, best - 1);
				if (size != 0) {
					memcpy(out, tmp, size);
					best = size;
				}
			}
#endif
			if (best == n)
				memcpy(out, src, n);
			else
				anyCompressed = 1;
			cursor += (uint32_t)best;
		}
		mpqfs_write_le32(buf + (size_t)sectorCount * 4, cursor);

		if (anyCompressed) {
			if (MPQFS_UNLIKELY(io->write(ds, buf, cursor) != cursor)) {
				rc = MPQFS_ERR_IO;
				goto done;
			}
			entry->compressed_size = cursor;
			entry->flags = MPQ_FILE_EXISTS | (multi ? MPQ_FILE_COMPRESS : MPQ_FILE_IMPLODE);
			goto done;
		}
	}

	/* Stored raw: no offset table, no compression flag. */
	if (MPQFS_UNLIKELY(io->write(ds, fileData, fileSize) != fileSize)) {
		rc = MPQFS_ERR_IO;
		goto done;
	}
	entry->compressed_size = fileSize;

done:
	PkWorkFree(work);
	free(tmp);
	free(buf);
	return rc;
}

/* -----------------------------------------------------------------------
 * Public API
 * ----------------------------------------------------------------------- */

unsigned mpqfs_writer_supported_compression(void)
{
	return SupportedMethods();
}

mpqfs_error_code mpqfs_writer_set_sector_size_shift(mpqfs_writer_t *writer, uint16_t shift)
{
	MPQFS_RET_CHECK(writer, MPQFS_ERR_INVALID_ARGUMENT);
	MPQFS_RET_CHECK(shift <= MPQFS_MAX_SECTOR_SHIFT, MPQFS_ERR_INVALID_ARGUMENT);
	/* The sector size is archive-wide, so it cannot change under files
	 * that were already written. */
	MPQFS_RET_CHECK(writer->file_count == 0, MPQFS_ERR_INVALID_ARGUMENT);
	writer->sector_size_shift = shift;
	return MPQFS_OK;
}

mpqfs_error_code mpqfs_writer_add_file_ex(mpqfs_writer_t *writer, const char *filename,
    const void *data, size_t size, unsigned methods)
{
	MPQFS_RET_CHECK(!(methods & ~SupportedMethods()), MPQFS_ERR_UNSUPPORTED_COMPRESSION);
	MPQFS_RET_CHECK(size <= UINT32_MAX, MPQFS_ERR_INVALID_ARGUMENT);
	return mpq_writer_add_encoded(writer, filename, data, size, MpqPackAndWriteFile, methods);
}
