// SPDX-License-Identifier: GPL-2.0-only
/*
 * mkvnpt-hdr2.c - Generate and verify 256-byte VNPT/EcoNet HDR2 headers
 *
 * Copyright (C) 2026 Gia Nguyen <truongphamgianguyen@chilanggialai.edu.vn>
 *
 * Replaces inline Python image recipes with a standalone C tool
 * suitable for OpenWrt tools/firmware-utils.
 *
 * HDR2 layout (256 bytes, little-endian u32 fields):
 *   0x00..0x03: Magic "HDR2"
 *   0x04..0x07: Header length (0x00000100 = 256)
 *   0x08..0x0b: Total image length (header + payload)
 *   0x0c..0x0f: Bitwise-inverted IEEE 802.3 CRC32 over payload [0x100..img_len)
 *   0x10..0x2f: Software version string (zero-padded, e.g. "G040E5VN0T0203\n")
 *   0x30..0x4f: Hardware/build tag string (zero-padded, "000_010_000_000\n")
 *   0x50..0xff: Reserved (zero-filled)
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HDR2_MAGIC		"HDR2"
#define HDR2_SIZE		256U
#define HDR2_STR_MAX		31U
#define HDR2_DEFAULT_VER	"G040E5VN0T0203\n"
#define HDR2_DEFAULT_TAG	"000_010_000_000\n"
#define HDR2_MAX_IMAGE_SIZE	(30U * 1024U * 1024U)

static uint32_t crc32_table[256];

static void crc32_init(void)
{
	uint32_t i, j, c;

	for (i = 0; i < 256; i++) {
		c = i;
		for (j = 0; j < 8; j++)
			c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
		crc32_table[i] = c;
	}
}

static uint32_t crc32_ieee(const uint8_t *buf, size_t len)
{
	uint32_t c = 0xFFFFFFFFU;
	size_t i;

	for (i = 0; i < len; i++)
		c = crc32_table[(c ^ buf[i]) & 0xFFU] ^ (c >> 8);
	return c ^ 0xFFFFFFFFU;
}

static void put_le32(uint8_t *dst, uint32_t v)
{
	dst[0] = (uint8_t)(v & 0xFFU);
	dst[1] = (uint8_t)((v >> 8) & 0xFFU);
	dst[2] = (uint8_t)((v >> 16) & 0xFFU);
	dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_le32(const uint8_t *src)
{
	return (uint32_t)src[0] |
	       ((uint32_t)src[1] << 8) |
	       ((uint32_t)src[2] << 16) |
	       ((uint32_t)src[3] << 24);
}

static uint8_t *read_entire_file(const char *path, size_t *out_len)
{
	FILE *fp;
	long sz;
	size_t len;
	uint8_t *buf;

	fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "mkvnpt-hdr2: cannot open '%s': %s\n",
			path, strerror(errno));
		return NULL;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fprintf(stderr, "mkvnpt-hdr2: fseek failed on '%s': %s\n",
			path, strerror(errno));
		fclose(fp);
		return NULL;
	}
	sz = ftell(fp);
	if (sz < 0) {
		fprintf(stderr, "mkvnpt-hdr2: ftell failed on '%s': %s\n",
			path, strerror(errno));
		fclose(fp);
		return NULL;
	}
	len = (size_t)sz;
	if (len > HDR2_MAX_IMAGE_SIZE) {
		fprintf(stderr, "mkvnpt-hdr2: '%s' exceeds max size (%zu > %u)\n",
			path, len, HDR2_MAX_IMAGE_SIZE);
		fclose(fp);
		return NULL;
	}
	rewind(fp);

	buf = malloc(len ? len : 1U);
	if (!buf) {
		fprintf(stderr, "mkvnpt-hdr2: out of memory reading '%s'\n",
			path);
		fclose(fp);
		return NULL;
	}
	if (len > 0 && fread(buf, 1, len, fp) != len) {
		fprintf(stderr, "mkvnpt-hdr2: read error on '%s'\n", path);
		free(buf);
		fclose(fp);
		return NULL;
	}
	fclose(fp);
	*out_len = len;
	return buf;
}

static int build_hdr(uint8_t hdr[HDR2_SIZE], uint32_t img_len, uint32_t crc_inv,
		     const char *ver, const char *tag)
{
	size_t ver_len = strlen(ver);
	size_t tag_len = strlen(tag);

	if (ver_len > HDR2_STR_MAX) {
		fprintf(stderr,
			"mkvnpt-hdr2: version string too long (%zu > %u)\n",
			ver_len, HDR2_STR_MAX);
		return -1;
	}
	if (tag_len > HDR2_STR_MAX) {
		fprintf(stderr,
			"mkvnpt-hdr2: tag string too long (%zu > %u)\n",
			tag_len, HDR2_STR_MAX);
		return -1;
	}

	memset(hdr, 0, HDR2_SIZE);
	memcpy(hdr, HDR2_MAGIC, 4);
	put_le32(hdr + 4, HDR2_SIZE);
	put_le32(hdr + 8, img_len);
	put_le32(hdr + 12, crc_inv);
	memcpy(hdr + 0x10, ver, ver_len);
	memcpy(hdr + 0x30, tag, tag_len);
	return 0;
}

static int cmd_verify(const char *path)
{
	size_t file_len = 0;
	uint8_t *buf = read_entire_file(path, &file_len);
	uint32_t hdr_len, img_len, crc_hdr, crc_calc;

	if (!buf)
		return 1;
	if (file_len <= HDR2_SIZE) {
		fprintf(stderr, "mkvnpt-hdr2: '%s' too small (%zu bytes)\n",
			path, file_len);
		free(buf);
		return 1;
	}
	if (memcmp(buf, HDR2_MAGIC, 4) != 0) {
		fprintf(stderr, "mkvnpt-hdr2: missing HDR2 magic in '%s'\n",
			path);
		free(buf);
		return 1;
	}
	hdr_len = get_le32(buf + 4);
	img_len = get_le32(buf + 8);
	crc_hdr = get_le32(buf + 12);

	if (hdr_len != HDR2_SIZE) {
		fprintf(stderr,
			"mkvnpt-hdr2: unexpected hdr_len=%u (expected %u)\n",
			hdr_len, HDR2_SIZE);
		free(buf);
		return 1;
	}
	if (img_len <= HDR2_SIZE || img_len > file_len ||
	    img_len > HDR2_MAX_IMAGE_SIZE) {
		fprintf(stderr,
			"mkvnpt-hdr2: invalid img_len=%u (file=%zu)\n",
			img_len, file_len);
		free(buf);
		return 1;
	}
	crc_calc = ~crc32_ieee(buf + HDR2_SIZE, img_len - HDR2_SIZE);
	if (crc_calc != crc_hdr) {
		fprintf(stderr,
			"mkvnpt-hdr2: CRC mismatch (hdr=0x%08x calc=0x%08x)\n",
			crc_hdr, crc_calc);
		free(buf);
		return 1;
	}
	printf("OK: HDR2 valid (hdr_len=%u img_len=%u crc=0x%08x)\n",
	       hdr_len, img_len, crc_hdr);
	free(buf);
	return 0;
}

static int cmd_finalize(const char *path, const char *ver, const char *tag)
{
	size_t file_len = 0;
	uint8_t *buf = read_entire_file(path, &file_len);
	uint8_t hdr[HDR2_SIZE];
	uint32_t crc_inv;
	FILE *fp;

	if (!buf)
		return 1;
	if (file_len <= HDR2_SIZE || file_len > HDR2_MAX_IMAGE_SIZE) {
		fprintf(stderr, "mkvnpt-hdr2: invalid image size %zu\n",
			file_len);
		free(buf);
		return 1;
	}
	if (memcmp(buf, HDR2_MAGIC, 4) != 0) {
		fprintf(stderr,
			"mkvnpt-hdr2: '%s' does not start with HDR2 prefix\n",
			path);
		free(buf);
		return 1;
	}

	crc_inv = ~crc32_ieee(buf + HDR2_SIZE, file_len - HDR2_SIZE);
	if (build_hdr(hdr, (uint32_t)file_len, crc_inv, ver, tag) != 0) {
		free(buf);
		return 1;
	}
	memcpy(buf, hdr, HDR2_SIZE);

	fp = fopen(path, "wb");
	if (!fp) {
		fprintf(stderr, "mkvnpt-hdr2: cannot write '%s': %s\n",
			path, strerror(errno));
		free(buf);
		return 1;
	}
	if (fwrite(buf, 1, file_len, fp) != file_len) {
		fprintf(stderr, "mkvnpt-hdr2: short write to '%s'\n", path);
		fclose(fp);
		free(buf);
		return 1;
	}
	if (fclose(fp) != 0) {
		fprintf(stderr, "mkvnpt-hdr2: close error on '%s': %s\n",
			path, strerror(errno));
		free(buf);
		return 1;
	}
	free(buf);
	return 0;
}

static int cmd_wrap(const char *in_path, const char *out_path,
		    const char *ver, const char *tag)
{
	size_t in_len = 0;
	uint8_t *payload = read_entire_file(in_path, &in_len);
	uint8_t hdr[HDR2_SIZE];
	uint32_t crc_inv;
	FILE *fp;

	if (!payload)
		return 1;
	if (in_len == 0 || in_len + HDR2_SIZE > HDR2_MAX_IMAGE_SIZE) {
		fprintf(stderr, "mkvnpt-hdr2: invalid payload size %zu\n",
			in_len);
		free(payload);
		return 1;
	}

	crc_inv = ~crc32_ieee(payload, in_len);
	if (build_hdr(hdr, (uint32_t)(in_len + HDR2_SIZE), crc_inv,
		      ver, tag) != 0) {
		free(payload);
		return 1;
	}

	fp = fopen(out_path, "wb");
	if (!fp) {
		fprintf(stderr, "mkvnpt-hdr2: cannot create '%s': %s\n",
			out_path, strerror(errno));
		free(payload);
		return 1;
	}
	if (fwrite(hdr, 1, HDR2_SIZE, fp) != HDR2_SIZE ||
	    fwrite(payload, 1, in_len, fp) != in_len) {
		fprintf(stderr, "mkvnpt-hdr2: write error on '%s'\n", out_path);
		fclose(fp);
		free(payload);
		return 1;
	}
	if (fclose(fp) != 0) {
		fprintf(stderr, "mkvnpt-hdr2: close error on '%s': %s\n",
			out_path, strerror(errno));
		free(payload);
		return 1;
	}
	free(payload);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage:\n"
		"  %s wrap <in.bin> <out.bin> [version] [tag]\n"
		"  %s finalize <prefixed.bin> [version] [tag]\n"
		"  %s verify <hdr2.bin>\n",
		prog, prog, prog);
}

int main(int argc, char **argv)
{
	crc32_init();
	if (argc < 3) {
		usage(argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "verify") == 0)
		return cmd_verify(argv[2]);
	if (strcmp(argv[1], "finalize") == 0)
		return cmd_finalize(argv[2],
				    argc > 3 ? argv[3] : HDR2_DEFAULT_VER,
				    argc > 4 ? argv[4] : HDR2_DEFAULT_TAG);
	if (strcmp(argv[1], "wrap") == 0 && argc >= 4)
		return cmd_wrap(argv[2], argv[3],
				argc > 4 ? argv[4] : HDR2_DEFAULT_VER,
				argc > 5 ? argv[5] : HDR2_DEFAULT_TAG);
	usage(argv[0]);
	return 2;
}
