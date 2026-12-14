/*
 * mpqfs — Minimal MPQ v1 archive reader/writer
 * SPDX-License-Identifier: MIT
 *
 * Internal header: MPQ v1 writer data structures.
 *
 * The writer creates MPQ v1 archives in the style used by DevilutionX
 * for its save-game files (.sv / .hsv):
 *   - PKWARE DCL implode compression (sector-based, with offset tables)
 *   - Falls back to uncompressed when compression doesn't help
 *   - No file-level encryption
 *   - Hash and block tables encrypted with standard MPQ keys
 *   - Both tables are hash_table_size entries (block table padded with zeros)
 *   - Tables placed before file data
 *
 * Layout produced:
 *   [MPQ Header  — 32 bytes]
 *   [Block table — hash_table_size × 16 bytes, encrypted]
 *   [Hash table  — hash_table_size × 16 bytes, encrypted]
 *   [File data   — PKWARE implode compressed, with sector offset tables]
 *
 * File data is streamed to disk during mpqfs_writer_add_file() so that
 * peak RAM usage does not scale with the total size of all files.  Only
 * per-file metadata (filename, offset, sizes, flags) is kept in memory.
 * The header and tables are written (or rewritten) during
 * mpqfs_writer_close() once all metadata is known.
 */

#ifndef MPQFS_MPQ_WRITER_H
#define MPQFS_MPQ_WRITER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "mpq_archive.h"
#include "mpq_platform.h"
#include "mpqfs/mpqfs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -----------------------------------------------------------------------
 * Per-file metadata stored in the writer (no file content buffered)
 * ----------------------------------------------------------------------- */

struct mpqfs_writer_file {
	char *filename;           /* Archive-relative path (owned, heap-allocated)
	                           * NULL for carry-forward entries that use raw hashes */
	uint32_t offset;          /* Offset of file data from archive start       */
	uint32_t compressed_size; /* Total on-disk size (offset table + sectors)   */
	uint32_t file_size;       /* Original uncompressed size                    */
	uint32_t flags;           /* Block flags (EXISTS, IMPLODE, etc.)           */
	int removed;              /* Non-zero if this entry has been removed       */
	int has_raw_hashes;       /* Non-zero if hash_a/hash_b are set directly   */
	uint32_t hash_a;          /* Pre-computed MPQ_HASH_NAME_A (carry-forward)  */
	uint32_t hash_b;          /* Pre-computed MPQ_HASH_NAME_B (carry-forward)  */
	uint32_t src_hash_slot;   /* Hash table slot in source archive (carry-fwd) */
};
typedef struct mpqfs_writer_file mpqfs_writer_file_t;

/* -----------------------------------------------------------------------
 * Writer state
 * ----------------------------------------------------------------------- */

#define MPQFS_WRITER_INITIAL_CAPACITY 16

struct mpqfs_writer {
	mpqfs_io_t io; /* Custom implementation for input/output */
	void *ds;      /* I/O data source */

	uint32_t hash_table_size;   /* Number of hash table entries (power of 2)*/
	uint16_t sector_size_shift; /* Sector size = 512 << shift (default 3)   */

	/* Dynamic array of file metadata (no file content stored). */
	mpqfs_writer_file_t *files;
	uint32_t file_count;    /* Number of files added so far             */
	uint32_t file_capacity; /* Allocated capacity of the files array    */

	uint32_t data_start;  /* Offset where file data begins (after hdr+tables) */
	uint32_t data_cursor; /* Current write offset for next file's data        */
};

/* -----------------------------------------------------------------------
 * Internal: pluggable file encoder
 *
 * Writes the on-disk data of one file at the current output position and
 * fills in entry->offset/compressed_size/file_size/flags.  |options| is
 * passed through from mpq_writer_add_encoded() unchanged.
 * ----------------------------------------------------------------------- */

typedef mpqfs_error_code (*mpq_writer_encode_fn)(const mpqfs_io_t *io, void *ds,
    const uint8_t *fileData, uint32_t fileSize,
    uint16_t sectorSizeShift,
    uint32_t fileOffset,
    mpqfs_writer_file_t *entry,
    unsigned options);

/* Add a file whose data is written by |encode|.  This is the shared body
 * of mpqfs_writer_add_file() and mpqfs_writer_add_file_ex(). */
mpqfs_error_code mpq_writer_add_encoded(mpqfs_writer_t *writer, const char *filename,
    const void *data, size_t size,
    mpq_writer_encode_fn encode, unsigned options);

#ifdef __cplusplus
}
#endif

#endif /* MPQFS_MPQ_WRITER_H */
