/*
 * mpqfs — Minimal MPQ v1 archive reader/writer
 * SPDX-License-Identifier: MIT
 *
 * Public API header.
 *
 * This is the only header consumers need to include.  It provides:
 *   - Archive open / close (reading)
 *   - File existence and size queries
 *   - Whole-file reads into caller-allocated or library-allocated buffers
 *   - Archive creation / writing (Diablo 1 save-game compatible)
 *   - Error reporting
 *
 * The library is written in C99 and compiles cleanly as C++11 or later
 * (up to C++20).  All public symbols use C linkage.
 */

#ifndef MPQFS_MPQFS_H
#define MPQFS_MPQFS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h> /* FILE* for mpqfs_open_fp */

/* -----------------------------------------------------------------------
 * Portability: bool
 *
 * In C++ bool is a keyword.  In C99 we need <stdbool.h>.
 * ----------------------------------------------------------------------- */

#ifndef __cplusplus
#include <stdbool.h>
#endif

/* -----------------------------------------------------------------------
 * MPQFS_HAS_FDOPEN — mirrors the detection in the internal platform
 * header so that the public API can conditionally declare mpqfs_open_fd.
 * ----------------------------------------------------------------------- */

#ifndef MPQFS_HAS_FDOPEN
#if defined(__PS2__) || defined(_3DS) || defined(__vita__) \
    || defined(__NX__)  /* Nintendo Switch (devkitPro) */  \
    || defined(NXDK)    /* original Xbox (nxdk) */         \
    || defined(__UWP__) /* Xbox UWP / Gaming Desktop */
#define MPQFS_HAS_FDOPEN 0
#elif defined(_MSC_VER) || defined(__DJGPP__) || defined(__unix__)      \
    || defined(__APPLE__) || defined(__linux__) || defined(__ANDROID__) \
    || defined(__EMSCRIPTEN__) || defined(__CYGWIN__) || defined(__HAIKU__)
#define MPQFS_HAS_FDOPEN 1
#else
#define MPQFS_HAS_FDOPEN 0
#endif
#endif

/* -----------------------------------------------------------------------
 * Visibility macros
 *
 * When the library is built as a static archive (the common case for
 * game engines), MPQFS_API expands to nothing.  For shared-library
 * builds, define MPQFS_SHARED before including this header.
 * ----------------------------------------------------------------------- */

#ifndef MPQFS_API
#if defined(MPQFS_SHARED)
#if defined(_WIN32) || defined(__CYGWIN__)
#ifdef MPQFS_BUILDING
#define MPQFS_API __declspec(dllexport)
#else
#define MPQFS_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) && __GNUC__ >= 4
#define MPQFS_API __attribute__((visibility("default")))
#else
#define MPQFS_API
#endif
#else
/* Static library — no special annotation needed. */
#define MPQFS_API
#endif
#endif

/* -----------------------------------------------------------------------
 * MPQFS_NODISCARD
 *
 * Expands to [[nodiscard]] where the compiler supports attaching it to a
 * type (C++17 or later, or C23), and to nothing otherwise.  Applied to
 * the mpqfs_error_code type itself, so every function returning it is
 * implicitly nodiscard.
 *
 * GCC/Clang's __attribute__((warn_unused_result)) is deliberately not
 * used as a fallback here: unlike [[nodiscard]], it only applies to
 * function types in C, not enum types, and would just emit a spurious
 * "attribute only applies to function types" warning.
 * ----------------------------------------------------------------------- */

#ifndef MPQFS_NODISCARD
#if defined(__cplusplus) && __cplusplus >= 201703L
#define MPQFS_NODISCARD [[nodiscard]]
#elif !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#define MPQFS_NODISCARD [[nodiscard]]
#else
#define MPQFS_NODISCARD /* unavailable on this compiler/language mode */
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -----------------------------------------------------------------------
 * User-defined data sources
 *
 * In addition to file descriptors, MPQ archives and writers can be
 * initialized from any source of data that supports a similar API, with
 * function calls for read, write, seek, and close.
 * ----------------------------------------------------------------------- */

typedef struct mpqfs_io {
	/* Read data in from I/O data source */
	size_t (*read)(void *, void *, size_t);

	/* Write data out to I/O data source */
	size_t (*write)(void *, const void *, size_t);

	/* Seek to a position in I/O data source */
	int (*seek)(void *, long, int);

	/* Closes the I/O data source */
	int (*close)(void *);
} mpqfs_io_t;

/* -----------------------------------------------------------------------
 * Opaque handles
 *
 * All API functions that take an archive pointer require a non-NULL
 * handle previously obtained from one of the mpqfs_open*() functions.
 *
 * The writer handle is obtained from mpqfs_writer_create*() and is
 * consumed by mpqfs_writer_close() or mpqfs_writer_discard().
 * ----------------------------------------------------------------------- */

typedef struct mpqfs_archive mpqfs_archive_t;
typedef struct mpqfs_writer mpqfs_writer_t;
typedef struct mpqfs_stream mpqfs_stream_t;

/* -----------------------------------------------------------------------
 * Error handling
 *
 * Every fallible function returns an mpqfs_error_code.  MPQFS_OK (0)
 * means success; any other value means failure and no output parameter
 * is valid (pointers are set to NULL, sizes/positions to 0).
 *
 * mpqfs_error_message() maps a code to a static, human-readable string
 * for logging/diagnostics.  It does not carry call-specific detail (e.g.
 * which filename or errno was involved) — only the general category of
 * failure.
 * ----------------------------------------------------------------------- */

typedef enum MPQFS_NODISCARD mpqfs_error_code {
	/* Success. */
	MPQFS_OK = 0,

	/* NULL/out-of-range argument. */
	MPQFS_ERR_INVALID_ARGUMENT,

	/* Allocation failed. */
	MPQFS_ERR_OUT_OF_MEMORY,

	/*
	 * Underlying fopen/fread/fwrite/fseek failed.  The specific OS error
	 * is available via errno immediately after the call returns, on
	 * platforms where mpqfs uses errno-setting stdio calls
	 * (fopen/fdopen/fread/fwrite/fseek).
	 */
	MPQFS_ERR_IO,

	/* MPQ signature not found. */
	MPQFS_ERR_NOT_MPQ,

	/* Format version other than v1 / 0. */
	MPQFS_ERR_UNSUPPORTED_VERSION,

	/* Malformed header, tables, or sector data. */
	MPQFS_ERR_CORRUPT_ARCHIVE,

	/* Requested file does not exist in the archive. */
	MPQFS_ERR_FILE_NOT_FOUND,

	/* Hash table entry index out of range. */
	MPQFS_ERR_INVALID_HASH,

	/* Encrypted file opened without a filename. */
	MPQFS_ERR_ENCRYPTED_NO_KEY,

	/* Compression method unknown/not built in. */
	MPQFS_ERR_UNSUPPORTED_COMPRESSION,

	/* A decompression call failed. */
	MPQFS_ERR_DECOMPRESS_FAILED,

	/* Caller-supplied buffer too small. */
	MPQFS_ERR_BUFFER_TOO_SMALL,

	/* Writer's hash table has no room left. */
	MPQFS_ERR_HASH_TABLE_FULL,

	/* Archive has no known filesystem path to clone. */
	MPQFS_ERR_NO_PATH,
} mpqfs_error_code;

/**
 * Return a static, human-readable description of an error code.
 *
 * The returned pointer is valid for the lifetime of the program and does
 * not need to be freed.
 *
 * @param code  An mpqfs_error_code value.
 * @return      A human-readable description, or "unknown error" for an
 *              unrecognized code.
 */
MPQFS_API const char *mpqfs_error_message(mpqfs_error_code code);

/* -----------------------------------------------------------------------
 * Archive lifecycle (reading)
 * ----------------------------------------------------------------------- */

/**
 * Open an MPQ archive from a filesystem path.
 *
 * The archive file is kept open for the lifetime of the returned handle;
 * call mpqfs_close() when done.
 *
 * @param path         Filesystem path to the .mpq file (e.g. "DIABDAT.MPQ").
 * @param out_archive  Receives the opaque archive handle on success, or
 *                      NULL on failure.  Must not be NULL.
 * @return              MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_open(const char *path, mpqfs_archive_t **out_archive);

/**
 * Open an MPQ archive from an already-open FILE pointer.
 *
 * This is the most portable open variant — FILE* is available on every
 * platform.  The library does NOT take ownership of the FILE*; the caller
 * must ensure it remains valid for the lifetime of the returned handle
 * and must fclose() it after calling mpqfs_close().
 *
 * @param fp           A readable FILE* positioned anywhere; the library
 *                      will scan for the MPQ header.
 * @param out_archive  Receives the opaque archive handle on success, or
 *                      NULL on failure.  Must not be NULL.
 * @return              MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_open_fp(FILE *fp, mpqfs_archive_t **out_archive);

#if MPQFS_HAS_FDOPEN

/**
 * Open an MPQ archive from an already-open file descriptor.
 *
 * The library takes ownership of the descriptor — it will be closed when
 * mpqfs_close() is called on the returned handle.
 *
 * This function is only available on platforms that provide fdopen()
 * (POSIX, Windows via _fdopen, DJGPP).  Check MPQFS_HAS_FDOPEN.
 *
 * @param fd           A readable file descriptor positioned anywhere; the
 *                      library will scan for the MPQ header.
 * @param out_archive  Receives the opaque archive handle on success, or
 *                      NULL on failure.  Must not be NULL.
 * @return              MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_open_fd(int fd, mpqfs_archive_t **out_archive);

#endif /* MPQFS_HAS_FDOPEN */

/**
 * Open an MPQ archive from a user-defined I/O data source.
 *
 * The user must define read, seek, and close functions for the I/O data
 * source by assigning the members of the mpqfs_io_t struct. The pointer
 * to the data source will be passed as the first argument of each
 * function call. Call mpqfs_close() when done.
 *
 * @param io           An interface for a custom I/O implementation.
 * @param ds           User-defined source of the I/O data.
 * @param out_archive  Receives the opaque archive handle on success, or
 *                      NULL on failure.  Must not be NULL.
 * @return              MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_open_io(const mpqfs_io_t *io, void *ds, mpqfs_archive_t **out_archive);

/**
 * Create an independent clone of an open archive.
 *
 * The clone re-opens the underlying file so that it has its own FILE*
 * and can be read concurrently with the original.  The clone must be
 * closed independently with mpqfs_close().
 *
 * This is needed for thread-safe streaming: the audio thread gets
 * a cloned archive so its fseek/fread calls don't race with the main
 * thread.
 *
 * Fails with MPQFS_ERR_NO_PATH if the original was opened via
 * mpqfs_open_fp and the path is not known.
 *
 * @param archive    Handle to clone (must not be NULL).
 * @param out_archive  Receives the new archive handle on success, or
 *                      NULL on failure.  Must not be NULL.
 * @return              MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_clone(const mpqfs_archive_t *archive,
    mpqfs_archive_t **out_archive);

/**
 * Close an archive and free all associated resources.
 *
 * If the archive was opened with mpqfs_open() or mpqfs_open_fd(), the
 * underlying file is closed.  If opened with mpqfs_open_fp(), the FILE*
 * is NOT closed — the caller retains ownership.
 *
 * @param archive  Handle to close (NULL is safely ignored).
 */
MPQFS_API void mpqfs_close(mpqfs_archive_t *archive);

/* -----------------------------------------------------------------------
 * File queries
 * ----------------------------------------------------------------------- */

/**
 * Check whether a named file exists in the archive.
 *
 * Filenames use backslash (`\`) separators and are matched
 * case-insensitively, following MPQ conventions.  Forward slashes are
 * normalised automatically.
 *
 * @param archive   Open archive handle.
 * @param filename  Archive-relative path (e.g. "levels\\l1data\\l1.min").
 * @return          true if the file exists, false otherwise.
 */
MPQFS_API bool mpqfs_has_file(mpqfs_archive_t *archive, const char *filename);

/**
 * Look up a filename and return its hash table entry index.
 *
 * This performs the full hash-table probe (computing the table index,
 * name_a, and name_b hashes internally) and returns the position within
 * the archive's hash table where the matching entry was found.
 *
 * The returned value can be passed to mpqfs_has_file_hash(),
 * mpqfs_file_size_from_hash(), mpqfs_open_io_from_hash(), or
 * mpqfs_open_rwops_from_hash() to avoid redundant hashing on
 * subsequent operations for the same file.
 *
 * @param archive   Open archive handle.
 * @param filename  Archive-relative path (e.g. "levels\\l1data\\l1.min").
 * @return          Hash table entry index, or UINT32_MAX if not found.
 */
MPQFS_API uint32_t mpqfs_find_hash(mpqfs_archive_t *archive, const char *filename);

/**
 * Check whether a hash table entry refers to a valid, existing file.
 *
 * The hash parameter is a hash table entry index — the position within
 * the archive's hash table where a file's entry was found (e.g. as
 * returned by an earlier lookup).  This allows callers that have already
 * resolved a filename to a hash table slot to skip redundant hashing.
 *
 * @param archive  Open archive handle.
 * @param hash     Hash table entry index.
 * @return         true if the entry refers to a valid, existing file.
 */
MPQFS_API bool mpqfs_has_file_hash(mpqfs_archive_t *archive, uint32_t hash);

/**
 * Return the uncompressed size of a file in the archive.
 *
 * @param archive   Open archive handle.
 * @param filename  Archive-relative path.
 * @param out_size  Receives the uncompressed size in bytes on success, or
 *                    0 on failure.  Must not be NULL.
 * @return           MPQFS_OK on success, or an error code (e.g.
 *                    MPQFS_ERR_FILE_NOT_FOUND).
 */
MPQFS_API mpqfs_error_code mpqfs_file_size(mpqfs_archive_t *archive,
    const char *filename, size_t *out_size);

/**
 * @brief Return the uncompressed size of the file identified by hash.
 *
 * This is the hash-based counterpart of mpqfs_file_size().  The @p hash
 * parameter is a hash table entry index obtained from mpqfs_find_hash().
 *
 * @param archive   Open archive handle.
 * @param hash      Hash table entry index.
 * @param out_size  Receives the uncompressed size in bytes on success, or
 *                    0 on failure.  Must not be NULL.
 * @return           MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_file_size_from_hash(mpqfs_archive_t *archive,
    uint32_t hash, size_t *out_size);

/* -----------------------------------------------------------------------
 * Whole-file reads
 * ----------------------------------------------------------------------- */

/**
 * Read an entire file into a newly allocated buffer.
 *
 * The caller is responsible for calling free() on *out_data.
 *
 * @param archive   Open archive handle.
 * @param filename  Archive-relative path.
 * @param out_data  Receives a pointer to the file data on success, or
 *                    NULL on failure.  Must not be NULL.
 * @param out_size  Receives the number of bytes read on success, or 0 on
 *                    failure.  Must not be NULL.
 * @return           MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_read_file(mpqfs_archive_t *archive,
    const char *filename, void **out_data, size_t *out_size);

/**
 * Read an entire file into a caller-supplied buffer.
 *
 * @param archive         Open archive handle.
 * @param filename        Archive-relative path.
 * @param buffer          Destination buffer.
 * @param buffer_size     Size of the destination buffer in bytes.
 * @param out_bytes_read  Receives the number of bytes written to the
 *                          buffer on success, or 0 on failure.  Must not
 *                          be NULL.
 * @return                 MPQFS_OK on success, or an error code (e.g.
 *                          MPQFS_ERR_BUFFER_TOO_SMALL).
 */
MPQFS_API mpqfs_error_code mpqfs_read_file_into(mpqfs_archive_t *archive,
    const char *filename,
    void *buffer, size_t buffer_size,
    size_t *out_bytes_read);

/* -----------------------------------------------------------------------
 * File streaming
 *
 * These functions provide seekable, read-only access to individual files
 * inside an MPQ archive without reading the entire file into memory.
 * Only one sector's worth of data is held in memory at a time.
 *
 * The archive must remain open for the lifetime of the stream.
 * Closing a stream does NOT close the parent archive.
 * ----------------------------------------------------------------------- */

/**
 * Open a seekable, read-only stream to a file inside the archive.
 *
 * The stream decompresses sectors on demand, so only one sector's worth
 * of data is held in memory at a time — large files are NOT fully loaded.
 *
 * The archive must remain open for the lifetime of the stream.
 * Closing the stream does NOT close the archive.
 *
 * @param archive    Open archive handle.
 * @param filename   Archive-relative path (NUL-terminated).
 * @param out_stream  Receives the stream handle on success, or NULL on
 *                     failure.  Must not be NULL.
 * @return            MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_stream_open(mpqfs_archive_t *archive,
    const char *filename, mpqfs_stream_t **out_stream);

/**
 * Open a stream using a pre-resolved hash table entry index.
 *
 * This avoids redundant filename hashing when the caller has already
 * resolved the file via mpqfs_find_hash().
 *
 * @note Encrypted files are NOT supported by this function because the
 *       filename is not available for key derivation.  For Diablo 1
 *       assets (which are never encrypted) this is not a limitation.
 *
 * @param archive    Open archive handle.
 * @param hash       Hash table entry index (from mpqfs_find_hash()).
 * @param out_stream  Receives the stream handle on success, or NULL on
 *                     failure.  Must not be NULL.
 * @return            MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_stream_open_from_hash(mpqfs_archive_t *archive,
    uint32_t hash, mpqfs_stream_t **out_stream);

/**
 * Close a stream and free all associated memory.
 *
 * Does NOT close the parent archive.
 *
 * @param stream  Stream handle (NULL is safely ignored).
 */
MPQFS_API void mpqfs_stream_close(mpqfs_stream_t *stream);

/**
 * Read up to @p count bytes from the stream into @p buf.
 *
 * Advances the stream position by the number of bytes read.
 *
 * @param stream    Stream handle.
 * @param buf       Destination buffer.
 * @param count     Maximum number of bytes to read.
 * @param out_read  Receives the number of bytes read on success, or 0 on
 *                   failure.  Must not be NULL.
 * @return           MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_stream_read(mpqfs_stream_t *stream, void *buf,
    size_t count, size_t *out_read);

/**
 * Seek to an absolute position within the uncompressed file.
 *
 * @param stream        Stream handle.
 * @param offset        Byte offset (interpretation depends on @p whence).
 * @param whence        SEEK_SET, SEEK_CUR, or SEEK_END.
 * @param out_position  Receives the new absolute position on success, or
 *                        0 on failure.  Must not be NULL.
 * @return               MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_stream_seek(mpqfs_stream_t *stream,
    int64_t offset, int whence, int64_t *out_position);

/**
 * Return the current read position within the uncompressed file.
 *
 * @param stream        Stream handle.
 * @param out_position  Receives the current position in bytes on
 *                        success, or 0 on failure.  Must not be NULL.
 * @return               MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_stream_tell(mpqfs_stream_t *stream,
    int64_t *out_position);

/**
 * Return the total uncompressed size of the streamed file.
 *
 * @param stream    Stream handle.
 * @param out_size  Receives the total size in bytes on success, or 0 on
 *                   failure.  Must not be NULL.
 * @return           MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_stream_size(mpqfs_stream_t *stream,
    size_t *out_size);

/* -----------------------------------------------------------------------
 * Archive writing (Diablo 1 save-game compatible)
 *
 * The writer creates MPQ v1 archives in the style used by DevilutionX
 * for its save-game (.sv / .hsv) files:
 *
 *   - PKWARE DCL implode compression (sector-based, with offset tables)
 *   - Falls back to uncompressed storage when compression doesn't help
 *   - No file-level encryption
 *   - Hash and block tables encrypted with standard MPQ keys
 *   - Both tables are hash_table_size entries (block table padded with zeros)
 *   - Tables placed immediately after header, before file data
 *
 * Produced layout:
 *
 *   [MPQ Header  — 32 bytes]
 *   [Block table — hash_table_size × 16 bytes, encrypted]
 *   [Hash table  — hash_table_size × 16 bytes, encrypted]
 *   [File data   — PKWARE implode compressed, with sector offset tables]
 *
 * Typical usage:
 *
 *   mpqfs_writer_t *w;
 *   mpqfs_writer_create("save.sv", 16, &w);
 *   mpqfs_writer_add_file(w, "hero", hero_data, hero_size);
 *   mpqfs_writer_add_file(w, "game", game_data, game_size);
 *   mpqfs_writer_close(w);          // finalises and frees the writer
 *
 * If an error occurs before close, call mpqfs_writer_discard() to
 * release all resources without writing.
 *
 * The writer makes owned copies of all filenames and data passed to
 * mpqfs_writer_add_file(), so the caller may free them immediately.
 * ----------------------------------------------------------------------- */

/**
 * Create a new MPQ archive writer targeting a filesystem path.
 *
 * The file is opened for writing (truncated if it exists).  The writer
 * takes ownership of the file and will close it on mpqfs_writer_close()
 * or mpqfs_writer_discard().
 *
 * @param path             Filesystem path for the new archive.
 * @param hash_table_size  Desired number of hash table entries.  Will be
 *                         rounded up to the next power of two (minimum 4).
 *                         Must be larger than the number of files to add.
 * @param out_writer       Receives the writer handle on success, or NULL
 *                          on failure.  Must not be NULL.
 * @return                  MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_create(const char *path,
    uint32_t hash_table_size, mpqfs_writer_t **out_writer);

/**
 * Create a new MPQ archive writer targeting an already-open FILE pointer.
 *
 * The library does NOT take ownership of the FILE*; the caller must
 * ensure it remains valid until mpqfs_writer_close() or
 * mpqfs_writer_discard() is called, and must fclose() it afterwards.
 *
 * @param fp               A writable FILE* positioned at the desired
 *                         archive start (typically offset 0).
 * @param hash_table_size  Desired number of hash table entries (see above).
 * @param out_writer       Receives the writer handle on success, or NULL
 *                          on failure.  Must not be NULL.
 * @return                  MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_create_fp(FILE *fp,
    uint32_t hash_table_size, mpqfs_writer_t **out_writer);

#if MPQFS_HAS_FDOPEN

/**
 * Create a new MPQ archive writer targeting a file descriptor.
 *
 * The library takes ownership of the descriptor — it will be closed
 * when mpqfs_writer_close() or mpqfs_writer_discard() is called.
 *
 * @param fd               A writable file descriptor.
 * @param hash_table_size  Desired number of hash table entries (see above).
 * @param out_writer       Receives the writer handle on success, or NULL
 *                          on failure.  Must not be NULL.
 * @return                  MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_create_fd(int fd,
    uint32_t hash_table_size, mpqfs_writer_t **out_writer);

#endif /* MPQFS_HAS_FDOPEN */

/**
 * Create a new MPQ archive writer targeting a user-defined I/O data
 * source.
 *
 * The user must define write, seek, and close functions for the I/O data
 * source by assigning the members of the mpqfs_io_t struct. The pointer
 * to the data source will be passed as the first argument of each
 * function call. Call mpqfs_close() when done.
 *
 * @param io               An interface for a custom I/O implementation.
 * @param ds               User-defined source of the I/O data.
 * @param hash_table_size  Desired number of hash table entries (see above).
 * @param out_writer       Receives the writer handle on success, or NULL
 *                          on failure.  Must not be NULL.
 * @return                  MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_create_io(const mpqfs_io_t *io,
    void *ds, uint32_t hash_table_size, mpqfs_writer_t **out_writer);

/**
 * Add a file to the archive being constructed.
 *
 * The writer makes owned copies of both the filename and the data, so
 * the caller may free them immediately after this call returns.
 *
 * Files are compressed with PKWARE DCL implode (sector-based) and
 * stored without file-level encryption, matching the DevilutionX save
 * format.  If compression does not reduce the file size, it is stored
 * uncompressed.  The block table entry will have the MPQ_FILE_EXISTS
 * flag, and additionally MPQ_FILE_IMPLODE if any sector compressed.
 *
 * @param writer    Writer handle.
 * @param filename  Archive-relative path (e.g. "hero" or "game\\0.dun").
 *                  Uses backslash separators per MPQ convention; forward
 *                  slashes are accepted and normalised during hashing.
 * @param data      Pointer to the file data (may be NULL if size is 0).
 * @param size      Size of the file data in bytes.
 * @return          MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_add_file(mpqfs_writer_t *writer,
    const char *filename,
    const void *data, size_t size);

/**
 * Check whether a file with the given name has been added to the writer.
 *
 * Only considers files that have not been removed via
 * mpqfs_writer_remove_file().
 *
 * @param writer    Writer handle.
 * @param filename  Archive-relative filename to look up.
 * @return          true if the file exists (and has not been removed).
 */
MPQFS_API bool mpqfs_writer_has_file(const mpqfs_writer_t *writer,
    const char *filename);

/**
 * Rename a previously added file in the writer's metadata.
 *
 * The file data is already on disk and is not moved.  Only the filename
 * stored in the writer's metadata is changed, which affects the hash
 * table entry that will be generated during mpqfs_writer_close().
 *
 * Fails with MPQFS_ERR_FILE_NOT_FOUND if @p old_name is not found (or
 * was already removed).
 *
 * @param writer    Writer handle.
 * @param old_name  Current archive-relative filename.
 * @param new_name  New archive-relative filename.
 * @return          MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_rename_file(mpqfs_writer_t *writer,
    const char *old_name,
    const char *new_name);

/**
 * Remove a previously added file from the writer's metadata.
 *
 * The file data already written to disk is not reclaimed (there will
 * be a small amount of dead space in the archive).  The file's block
 * and hash table entries will be omitted from the tables written by
 * mpqfs_writer_close().
 *
 * Fails with MPQFS_ERR_FILE_NOT_FOUND if @p filename is not found (or
 * was already removed).
 *
 * @param writer    Writer handle.
 * @param filename  Archive-relative filename to remove.
 * @return          MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_remove_file(mpqfs_writer_t *writer,
    const char *filename);

/**
 * Copy a file from an existing archive into the writer without
 * decompressing or recompressing it.
 *
 * The raw on-disk data (sector offset table + compressed sectors) is
 * read from @p archive and written directly to the new archive.  This
 * is both memory-efficient (only one file's compressed data in RAM at
 * a time) and CPU-efficient (no decompression/recompression).
 *
 * The file is identified by its block table index in @p archive.
 * It will be stored under @p filename in the new archive.
 *
 * @param writer       Writer handle.
 * @param filename     Archive-relative filename for the new entry.
 * @param archive      Open source archive to read from.
 * @param block_index  Block table index of the file in @p archive.
 * @return             MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_carry_forward(mpqfs_writer_t *writer,
    const char *filename,
    mpqfs_archive_t *archive,
    uint32_t block_index);

/**
 * Carry forward all valid files from an existing archive into the writer.
 *
 * This iterates over the source archive's hash and block tables and
 * copies every valid file entry's raw compressed data into the new
 * archive without decompressing or recompressing it.
 *
 * Because MPQ hash tables do not store filenames (only hashes), the
 * original hash_a / hash_b values are preserved directly.  This means
 * the carried-forward entries bypass filename-based hashing entirely.
 *
 * Files in the source whose hash_a/hash_b collide with a file already
 * present in the writer (added via mpqfs_writer_add_file or a previous
 * carry-forward) are silently skipped, so the caller can add or
 * overwrite files before or after calling this function.
 *
 * This is used by DevilutionX's MpqWriter to preserve files from a
 * previous save session when re-opening the same .sv file.
 *
 * @param writer   Writer handle.
 * @param archive  Open source archive to read from.
 * @return         MPQFS_OK on success, or an error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_carry_forward_all(mpqfs_writer_t *writer,
    mpqfs_archive_t *archive);

#if defined(MPQFS_HAS_WRITER_EX) && MPQFS_HAS_WRITER_EX

/*
 * Extended writer (built with MPQFS_WRITER_EX=ON)
 *
 * For packing archives that are distributed rather than rewritten, such
 * as mod archives: the caller picks the compression methods per file and
 * the sector size, and the writer spends extra time to get the smallest
 * output.
 */

/* Compression method flags for mpqfs_writer_add_file_ex().  The values
 * are the MPQ sector method bytes. */
#define MPQFS_COMPRESS_NONE 0x00U
#define MPQFS_COMPRESS_ZLIB 0x02U
#define MPQFS_COMPRESS_PKWARE 0x08U
#define MPQFS_COMPRESS_BZIP2 0x10U

/**
 * Return the MPQFS_COMPRESS_* methods this build can write.  PKWARE is
 * always available, zlib and bzip2 depend on MPQFS_USE_ZLIB and
 * MPQFS_USE_BZIP2.
 */
MPQFS_API unsigned mpqfs_writer_supported_compression(void);

/**
 * Set the archive's sector size to 512 << @p shift bytes (default 3,
 * 4096 bytes, as in the original Diablo archives).
 *
 * Larger sectors let zlib and bzip2 compress better, but every open
 * stream keeps one decompressed sector in memory.  The sector size is
 * archive-wide, so this must be called before any file is added (or
 * carried forward).  @p shift may be at most 10 (512 KiB).
 *
 * @return MPQFS_OK, or MPQFS_ERR_INVALID_ARGUMENT if @p shift is out of
 *         range or files were already added.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_set_sector_size_shift(mpqfs_writer_t *writer,
    uint16_t shift);

/**
 * Add a file, compressed with the given methods.
 *
 *   - MPQFS_COMPRESS_NONE: stored raw, readable by any MPQ reader.
 *   - MPQFS_COMPRESS_PKWARE alone: MPQ_FILE_IMPLODE, the layout of the
 *     original Diablo archives.
 *   - Any other combination: MPQ_FILE_COMPRESS, and each sector uses
 *     whichever of the given methods gives the smallest result.
 *
 * Sectors that do not shrink are stored raw, and a file where no sector
 * shrinks is stored without an offset table.  PKWARE output is the
 * smallest the DCL format allows, so it is much slower than
 * mpqfs_writer_add_file().
 *
 * @param writer    Writer handle.
 * @param filename  Archive-relative path, as for mpqfs_writer_add_file().
 * @param data      Pointer to the file data (may be NULL if size is 0).
 * @param size      Size of the file data in bytes.
 * @param methods   Bitwise OR of MPQFS_COMPRESS_* flags.
 * @return          MPQFS_OK on success, MPQFS_ERR_UNSUPPORTED_COMPRESSION
 *                  if a method is not in
 *                  mpqfs_writer_supported_compression(), or another
 *                  error code.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_add_file_ex(mpqfs_writer_t *writer,
    const char *filename,
    const void *data, size_t size,
    unsigned methods);

#endif /* MPQFS_HAS_WRITER_EX */

/**
 * Finalise the archive and close the writer.
 *
 * This writes the MPQ header, all file data, and the encrypted hash
 * and block tables to the output file, then frees all resources held
 * by the writer.
 *
 * After this call the writer handle is invalid (freed) regardless of
 * whether the call succeeded or failed.
 *
 * @param writer  Writer handle (consumed — do not use after this call).
 * @return        MPQFS_OK on success, or an error code if writing failed.
 */
MPQFS_API mpqfs_error_code mpqfs_writer_close(mpqfs_writer_t *writer);

/**
 * Discard a writer without writing any archive data.
 *
 * All resources held by the writer are freed.  If the writer owns the
 * underlying file handle, it is closed.  No archive data is written.
 *
 * @param writer  Writer handle (consumed — do not use after this call).
 *                NULL is safely ignored.
 */
MPQFS_API void mpqfs_writer_discard(mpqfs_writer_t *writer);

/* -----------------------------------------------------------------------
 * Crypto primitives
 *
 * These expose the internal MPQ cryptographic functions for use by
 * consumers that implement their own MPQ writer (e.g. DevilutionX's
 * MpqWriter).  Every function calls mpqfs_crypto_init() internally,
 * so explicit initialisation is never required.
 * ----------------------------------------------------------------------- */

/**
 * Initialise the global MPQ encryption table.
 *
 * Called automatically by mpqfs_open() / mpqfs_writer_create() and by
 * every other public crypto function.  Idempotent and thread-safe
 * after the first call.  Provided for consumers that want to be
 * explicit about initialisation order.
 */
MPQFS_API void mpqfs_crypto_init(void);

/**
 * Compute an MPQ hash for a NUL-terminated filename.
 *
 * hash_type is one of:
 *   MPQFS_HASH_TABLE_INDEX (0x000)
 *   MPQFS_HASH_NAME_A      (0x100)
 *   MPQFS_HASH_NAME_B      (0x200)
 *   MPQFS_HASH_FILE_KEY    (0x300)
 *
 * @param str        NUL-terminated string to hash.
 * @param hash_type  One of the MPQFS_HASH_* constants.
 * @return           The 32-bit hash value.
 */
MPQFS_API uint32_t mpqfs_hash_string(const char *str, uint32_t hashType);

/**
 * Length-delimited variant (no NUL terminator required).
 *
 * @param str        Pointer to the string data.
 * @param len        Number of bytes to hash.
 * @param hash_type  One of the MPQFS_HASH_* constants.
 * @return           The 32-bit hash value.
 */
MPQFS_API uint32_t mpqfs_hash_string_s(const char *str, size_t len,
    uint32_t hashType);

/**
 * Encrypt an array of uint32_t values in-place.
 *
 * Input data is in host byte order.  On big-endian systems the result
 * is byte-swapped to little-endian, ready for writing to an MPQ file.
 * On little-endian systems this is a no-op since host == LE.
 *
 * @param data   Pointer to the data to encrypt (host order in, LE out).
 * @param count  Number of uint32_t words (NOT bytes).
 * @param key    Encryption key.
 */
MPQFS_API void mpqfs_encrypt_block(uint32_t *data, size_t count, uint32_t key);

/**
 * Decrypt an array of uint32_t values in-place.
 *
 * Input data is little-endian (as read from an MPQ file).  On big-endian
 * systems the data is byte-swapped to host order before decryption.
 * On little-endian systems this is a no-op since host == LE.
 *
 * @param data   Pointer to the data to decrypt (LE in, host order out).
 * @param count  Number of uint32_t words (NOT bytes).
 * @param key    Decryption key.
 */
MPQFS_API void mpqfs_decrypt_block(uint32_t *data, size_t count, uint32_t key);

/* Hash-type constants */
#define MPQFS_HASH_TABLE_INDEX 0x000
#define MPQFS_HASH_NAME_A 0x100
#define MPQFS_HASH_NAME_B 0x200
#define MPQFS_HASH_FILE_KEY 0x300

/* Pre-calculated encryption keys for the block and hash tables.
 * These are hash("(block table)", MPQFS_HASH_FILE_KEY) and
 * hash("(hash table)", MPQFS_HASH_FILE_KEY) respectively.       */
#define MPQFS_BLOCK_TABLE_KEY 3968054179u
#define MPQFS_HASH_TABLE_KEY 3283040112u

/* -----------------------------------------------------------------------
 * Convenience: compute a file-hash triple
 *
 * DevilutionX pre-computes { hash_table_index, name_a, name_b } for
 * filenames and stores them for fast lookup.
 * ----------------------------------------------------------------------- */

/**
 * Compute the three MPQ hash values for a NUL-terminated filename.
 *
 * @param filename   NUL-terminated filename to hash.
 * @param out_index  Receives hash(filename, MPQFS_HASH_TABLE_INDEX).  May be NULL.
 * @param out_hash_a Receives hash(filename, MPQFS_HASH_NAME_A).  May be NULL.
 * @param out_hash_b Receives hash(filename, MPQFS_HASH_NAME_B).  May be NULL.
 */
MPQFS_API void mpqfs_file_hash(const char *filename,
    uint32_t *outIndex,
    uint32_t *outHashA,
    uint32_t *outHashB);

/**
 * Length-delimited variant (no NUL terminator required).
 *
 * @param filename   Pointer to the filename data.
 * @param len        Number of bytes.
 * @param out_index  Receives hash(filename, MPQFS_HASH_TABLE_INDEX).  May be NULL.
 * @param out_hash_a Receives hash(filename, MPQFS_HASH_NAME_A).  May be NULL.
 * @param out_hash_b Receives hash(filename, MPQFS_HASH_NAME_B).  May be NULL.
 */
MPQFS_API void mpqfs_file_hash_s(const char *filename, size_t len,
    uint32_t *outIndex,
    uint32_t *outHashA,
    uint32_t *outHashB);

/* -----------------------------------------------------------------------
 * PKWARE DCL compress / decompress
 *
 * These expose the internal PKWARE Data Compression Library (DCL)
 * implode/explode routines as public API, allowing consumers to
 * compress and decompress arbitrary data without a separate PKWare
 * library.
 * ----------------------------------------------------------------------- */

/**
 * PKWARE DCL "implode" — compress src into dst.
 *
 * On entry *dst_size holds the capacity of dst.
 * On success *dst_size is updated to the compressed size.
 *
 * @param src        Source data to compress.
 * @param src_size   Size of source data in bytes.
 * @param dst        Destination buffer.
 * @param dst_size   In: capacity of dst.  Out: compressed size.
 * @param dict_bits  Dictionary size: 4 (1024), 5 (2048), or 6 (4096).
 * @return           0 on success, non-zero on error (output too small, etc.).
 */
MPQFS_API int mpqfs_pk_implode(const uint8_t *src, size_t srcSize,
    uint8_t *dst, size_t *dstSize,
    int dictBits);

/**
 * PKWARE DCL "explode" — decompress src into dst.
 *
 * On entry *dst_size holds the capacity of dst (expected uncompressed size).
 * On success *dst_size is updated to the actual decompressed size.
 *
 * @param src        Compressed source data.
 * @param src_size   Size of compressed data in bytes.
 * @param dst        Destination buffer.
 * @param dst_size   In: capacity of dst.  Out: decompressed size.
 * @return           0 on success, non-zero on error (corrupt input, etc.).
 */
MPQFS_API int mpqfs_pk_explode(const uint8_t *src, size_t srcSize,
    uint8_t *dst, size_t *dstSize);

#ifdef __cplusplus
}
#endif

#endif /* MPQFS_MPQFS_H */
