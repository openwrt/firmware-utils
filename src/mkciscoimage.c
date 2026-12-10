// SPDX-License-Identifier: GPL-2.0-only
/*
 * mkciscoimage - create Cisco AP3G2 (Montserrat) firmware images
 *
 * Copyright (C) 2026 Leif Davisson
 *
 * Cisco Aironet AP3G2 ROMMON and secondary bootloader expect a 112-byte
 * big-endian container header with dual CRC16-CCITT checksums and a CW_
 * metadata trailer:
 *   - 0x34..0x35: segment CRC16-CCITT chained over header[0x38:0x70] and payload
 *   - 0x36..0x37: header CRC16-CCITT over header[0x00:0x36]
 *
 * Supported segment types:
 *   - raw  (type 0, magic "MZIP", default entry 0x01500000): uncompressed
 *   - mzip (type 1, magic "MZIP", default entry 0x02003000): PKZIP deflate
 *   - lzma (type 3, magic "LZMA", default entry 0x01003000): pre-compressed LZMA
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#define HEADER_SIZE		0x70
#define HEADER_VERSION		1

#define SEG_TYPE_RAW		0
#define SEG_TYPE_MZIP		1
#define SEG_TYPE_LZMA		3

#define ENTRY_ADDR_RAW		0x01500000U
#define ENTRY_ADDR_MZIP		0x02003000U
#define ENTRY_ADDR_LZMA		0x01003000U

#define MEM_PAD_RAW		0x00010000U
#define MEM_PAD_COMPRESSED	0x00100000U

#define HDR_OFF_MAGIC		0x00
#define HDR_OFF_VERSION		0x04
#define HDR_OFF_ENTRY		0x08
#define HDR_OFF_UNK1		0x0c
#define HDR_OFF_UNK2		0x10
#define HDR_OFF_SEG_CRC		0x34
#define HDR_OFF_HDR_CRC		0x36
#define HDR_OFF_HDR_SIZE	0x38
#define HDR_OFF_LOAD_ADDR	0x3c
#define HDR_OFF_SEG_TYPE	0x40
#define HDR_OFF_PAYLOAD_LEN	0x44
#define HDR_OFF_UNCOMP_LEN	0x48
#define HDR_OFF_MEM_REQ		0x4c

#define ZIP_LFH_SIG		0x04034b50U
#define ZIP_CDFH_SIG		0x02014b50U
#define ZIP_EOCD_SIG		0x06054b50U
#define ZIP_LFH_SIZE		30
#define ZIP_CDFH_SIZE		46
#define ZIP_EOCD_SIZE		22
#define ZIP_METHOD_DEFLATE	8
#define ZIP_VERSION_20		20
#define ZIP_MOD_DATE_DEFAULT	0x0021

#define LZMA_ALONE_HDR_SIZE	13

static const char cw_family_tag[] = "CW_FAMILY$";
static const char cw_trailer[] =
	"CW_BEGIN$-gs-openwrt-m$\n"
	"CW_IMAGE$AP3G2-OPENWRT-M$\n"
	"CW_FAMILY$AP3G2$\n"
	"CW_FEATURE$WIRELESS LAN$\n"
	"CW_MAGIC$$\n"
	"CW_END$-gs-openwrt-m$\n";

static const uint16_t crc16_ccitt_table[256] = {
	0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
	0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef,
	0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
	0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de,
	0x2462, 0x3443, 0x0420, 0x1401, 0x64e6, 0x74c7, 0x44a4, 0x5485,
	0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
	0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4,
	0xb75b, 0xa77a, 0x9719, 0x8738, 0xf7df, 0xe7fe, 0xd79d, 0xc7bc,
	0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
	0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b,
	0x5af5, 0x4ad4, 0x7ab7, 0x6a96, 0x1a71, 0x0a50, 0x3a33, 0x2a12,
	0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
	0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41,
	0xedae, 0xfd8f, 0xcdec, 0xddcd, 0xad2a, 0xbd0b, 0x8d68, 0x9d49,
	0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
	0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78,
	0x9188, 0x81a9, 0xb1ca, 0xa1eb, 0xd10c, 0xc12d, 0xf14e, 0xe16f,
	0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
	0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e,
	0x02b1, 0x1290, 0x22f3, 0x32d2, 0x4235, 0x5214, 0x6277, 0x7256,
	0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
	0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405,
	0xa7db, 0xb7fa, 0x8799, 0x97b8, 0xe75f, 0xf77e, 0xc71d, 0xd73c,
	0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
	0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab,
	0x5844, 0x4865, 0x7806, 0x6827, 0x18c0, 0x08e1, 0x3882, 0x28a3,
	0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
	0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92,
	0xfd2e, 0xed0f, 0xdd6c, 0xcd4d, 0xbdaa, 0xad8b, 0x9de8, 0x8dc9,
	0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
	0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8,
	0x6e17, 0x7e36, 0x4e55, 0x5e74, 0x2e93, 0x3eb2, 0x0ed1, 0x1ef0,
};

static void put_be16(uint8_t *buf, uint16_t val)
{
	buf[0] = (uint8_t)(val >> 8);
	buf[1] = (uint8_t)(val & 0xff);
}

static void put_be32(uint8_t *buf, uint32_t val)
{
	buf[0] = (uint8_t)(val >> 24);
	buf[1] = (uint8_t)((val >> 16) & 0xff);
	buf[2] = (uint8_t)((val >> 8) & 0xff);
	buf[3] = (uint8_t)(val & 0xff);
}

static void put_le16(uint8_t *buf, uint16_t val)
{
	buf[0] = (uint8_t)(val & 0xff);
	buf[1] = (uint8_t)(val >> 8);
}

static void put_le32(uint8_t *buf, uint32_t val)
{
	buf[0] = (uint8_t)(val & 0xff);
	buf[1] = (uint8_t)((val >> 8) & 0xff);
	buf[2] = (uint8_t)((val >> 16) & 0xff);
	buf[3] = (uint8_t)(val >> 24);
}

static uint64_t get_le64(const uint8_t *buf)
{
	return ((uint64_t)buf[0]) |
	       ((uint64_t)buf[1] << 8) |
	       ((uint64_t)buf[2] << 16) |
	       ((uint64_t)buf[3] << 24) |
	       ((uint64_t)buf[4] << 32) |
	       ((uint64_t)buf[5] << 40) |
	       ((uint64_t)buf[6] << 48) |
	       ((uint64_t)buf[7] << 56);
}

static uint16_t crc16_ccitt(const uint8_t *data, size_t len, uint16_t remainder)
{
	uint16_t crc = (uint16_t)~remainder;
	size_t i;

	for (i = 0; i < len; i++) {
		uint8_t idx = (uint8_t)(((crc >> 8) ^ data[i]) & 0xff);

		crc = (uint16_t)((crc << 8) ^ crc16_ccitt_table[idx]);
	}

	return (uint16_t)~crc;
}

static int contains_bytes(const uint8_t *haystack, size_t hlen,
			  const char *needle, size_t nlen)
{
	size_t i;

	if (nlen == 0 || hlen < nlen)
		return 0;

	for (i = 0; i <= hlen - nlen; i++) {
		if (memcmp(haystack + i, needle, nlen) == 0)
			return 1;
	}

	return 0;
}

static int read_file_all(const char *path, uint8_t **out_buf, size_t *out_len)
{
	FILE *fp;
	long len;
	uint8_t *buf;

	fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return -1;
	}

	if (fseek(fp, 0, SEEK_END) != 0) {
		fprintf(stderr, "%s: cannot determine size\n", path);
		fclose(fp);
		return -1;
	}

	len = ftell(fp);
	if (len < 0 || fseek(fp, 0, SEEK_SET) != 0) {
		fprintf(stderr, "%s: cannot determine size\n", path);
		fclose(fp);
		return -1;
	}

	buf = malloc(len ? (size_t)len : 1);
	if (!buf) {
		fprintf(stderr, "out of memory\n");
		fclose(fp);
		return -1;
	}

	if (len > 0 && fread(buf, 1, (size_t)len, fp) != (size_t)len) {
		fprintf(stderr, "%s: read failed\n", path);
		free(buf);
		fclose(fp);
		return -1;
	}

	fclose(fp);
	*out_buf = buf;
	*out_len = (size_t)len;
	return 0;
}

static int pack_mzip_payload(const uint8_t *src, size_t src_len,
			     uint8_t **out_buf, size_t *out_len)
{
	const char member_name = '-';
	const size_t name_len = 1;
	z_stream zs;
	uLong bound;
	uint8_t *comp;
	uint8_t *zip;
	size_t comp_len;
	size_t lfh_total = ZIP_LFH_SIZE + name_len;
	size_t cdfh_total = ZIP_CDFH_SIZE + name_len;
	size_t cd_offset;
	size_t total_len;
	uint32_t crc;
	int ret;

	if (src_len > UINT32_MAX) {
		fprintf(stderr, "input too large for PKZIP\n");
		return -1;
	}

	memset(&zs, 0, sizeof(zs));
	ret = deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
			   -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
	if (ret != Z_OK) {
		fprintf(stderr, "deflateInit2 failed (%d)\n", ret);
		return -1;
	}

	bound = deflateBound(&zs, (uLong)src_len);
	comp = malloc(bound ? (size_t)bound : 1);
	if (!comp) {
		deflateEnd(&zs);
		fprintf(stderr, "out of memory\n");
		return -1;
	}

	zs.next_in = (Bytef *)src;
	zs.avail_in = (uInt)src_len;
	zs.next_out = comp;
	zs.avail_out = (uInt)bound;

	ret = deflate(&zs, Z_FINISH);
	comp_len = zs.total_out;
	deflateEnd(&zs);

	if (ret != Z_STREAM_END) {
		fprintf(stderr, "deflate failed (%d)\n", ret);
		free(comp);
		return -1;
	}

	cd_offset = lfh_total + comp_len;
	total_len = cd_offset + cdfh_total + ZIP_EOCD_SIZE;
	zip = calloc(1, total_len);
	if (!zip) {
		fprintf(stderr, "out of memory\n");
		free(comp);
		return -1;
	}

	crc = (uint32_t)crc32(0L, Z_NULL, 0);
	crc = (uint32_t)crc32(crc, src, (uInt)src_len);

	/* Local file header */
	put_le32(zip + 0, ZIP_LFH_SIG);
	put_le16(zip + 4, ZIP_VERSION_20);
	put_le16(zip + 6, 0);
	put_le16(zip + 8, ZIP_METHOD_DEFLATE);
	put_le16(zip + 10, 0);
	put_le16(zip + 12, ZIP_MOD_DATE_DEFAULT);
	put_le32(zip + 14, crc);
	put_le32(zip + 18, (uint32_t)comp_len);
	put_le32(zip + 22, (uint32_t)src_len);
	put_le16(zip + 26, (uint16_t)name_len);
	put_le16(zip + 28, 0);
	zip[ZIP_LFH_SIZE] = (uint8_t)member_name;

	/* Compressed payload */
	memcpy(zip + lfh_total, comp, comp_len);
	free(comp);

	/* Central directory file header */
	put_le32(zip + cd_offset + 0, ZIP_CDFH_SIG);
	put_le16(zip + cd_offset + 4, ZIP_VERSION_20);
	put_le16(zip + cd_offset + 6, ZIP_VERSION_20);
	put_le16(zip + cd_offset + 8, 0);
	put_le16(zip + cd_offset + 10, ZIP_METHOD_DEFLATE);
	put_le16(zip + cd_offset + 12, 0);
	put_le16(zip + cd_offset + 14, ZIP_MOD_DATE_DEFAULT);
	put_le32(zip + cd_offset + 16, crc);
	put_le32(zip + cd_offset + 20, (uint32_t)comp_len);
	put_le32(zip + cd_offset + 24, (uint32_t)src_len);
	put_le16(zip + cd_offset + 28, (uint16_t)name_len);
	put_le16(zip + cd_offset + 30, 0);
	put_le16(zip + cd_offset + 32, 0);
	put_le16(zip + cd_offset + 34, 0);
	put_le16(zip + cd_offset + 36, 0);
	put_le32(zip + cd_offset + 38, 0);
	put_le32(zip + cd_offset + 42, 0);
	zip[cd_offset + ZIP_CDFH_SIZE] = (uint8_t)member_name;

	/* End of central directory record */
	put_le32(zip + cd_offset + cdfh_total + 0, ZIP_EOCD_SIG);
	put_le16(zip + cd_offset + cdfh_total + 4, 0);
	put_le16(zip + cd_offset + cdfh_total + 6, 0);
	put_le16(zip + cd_offset + cdfh_total + 8, 1);
	put_le16(zip + cd_offset + cdfh_total + 10, 1);
	put_le32(zip + cd_offset + cdfh_total + 12, (uint32_t)cdfh_total);
	put_le32(zip + cd_offset + cdfh_total + 16, (uint32_t)cd_offset);
	put_le16(zip + cd_offset + cdfh_total + 20, 0);

	*out_buf = zip;
	*out_len = total_len;
	return 0;
}

static int parse_u32(const char *str, uint32_t *val)
{
	char *end = NULL;
	unsigned long tmp;

	errno = 0;
	tmp = strtoul(str, &end, 0);
	if (errno != 0 || !end || *end != '\0' || tmp > UINT32_MAX)
		return -1;

	*val = (uint32_t)tmp;
	return 0;
}

static void usage(const char *progname)
{
	fprintf(stderr,
		"Usage: %s -i <input> -o <output> [options]\n"
		"\n"
		"Options:\n"
		"  -i <file>   input binary file\n"
		"  -o <file>   output Cisco AP3G2 image file\n"
		"  -t <type>   segment type: raw (default), mzip, lzma\n"
		"  -e <addr>   entry point address (default depends on type)\n"
		"  -l <addr>   load address (defaults to entry address)\n"
		"  -u <size>   uncompressed size override (for lzma streams)\n"
		"  -h          show this help\n",
		progname);
}

int main(int argc, char *argv[])
{
	const char *in_path = NULL;
	const char *out_path = NULL;
	const char *type_str = "raw";
	const char *magic;
	uint32_t seg_type = SEG_TYPE_RAW;
	uint32_t entry_addr = 0;
	uint32_t load_addr = 0;
	uint32_t uncomp_override = 0;
	int have_entry = 0;
	int have_load = 0;
	int have_uncomp = 0;
	uint8_t *raw_buf = NULL;
	size_t raw_len = 0;
	uint8_t *payload = NULL;
	size_t payload_len = 0;
	size_t uncomp_len = 0;
	uint32_t mem_req;
	uint8_t hdr[HEADER_SIZE];
	uint16_t seg_crc;
	uint16_t hdr_crc;
	size_t trailer_len = sizeof(cw_trailer) - 1;
	FILE *fp = NULL;
	int ret = EXIT_FAILURE;
	int opt;

	while ((opt = getopt(argc, argv, "i:o:t:e:l:u:h")) != -1) {
		switch (opt) {
		case 'i':
			in_path = optarg;
			break;
		case 'o':
			out_path = optarg;
			break;
		case 't':
			type_str = optarg;
			break;
		case 'e':
			if (parse_u32(optarg, &entry_addr) != 0) {
				fprintf(stderr, "invalid entry address: %s\n",
					optarg);
				return EXIT_FAILURE;
			}
			have_entry = 1;
			break;
		case 'l':
			if (parse_u32(optarg, &load_addr) != 0) {
				fprintf(stderr, "invalid load address: %s\n",
					optarg);
				return EXIT_FAILURE;
			}
			have_load = 1;
			break;
		case 'u':
			if (parse_u32(optarg, &uncomp_override) != 0) {
				fprintf(stderr, "invalid uncompressed size: %s\n",
					optarg);
				return EXIT_FAILURE;
			}
			have_uncomp = 1;
			break;
		case 'h':
			usage(argv[0]);
			return EXIT_SUCCESS;
		default:
			usage(argv[0]);
			return EXIT_FAILURE;
		}
	}

	if (!in_path || !out_path) {
		usage(argv[0]);
		return EXIT_FAILURE;
	}

	if (strcmp(type_str, "raw") == 0) {
		seg_type = SEG_TYPE_RAW;
		magic = "MZIP";
		if (!have_entry)
			entry_addr = ENTRY_ADDR_RAW;
	} else if (strcmp(type_str, "mzip") == 0) {
		seg_type = SEG_TYPE_MZIP;
		magic = "MZIP";
		if (!have_entry)
			entry_addr = ENTRY_ADDR_MZIP;
	} else if (strcmp(type_str, "lzma") == 0) {
		seg_type = SEG_TYPE_LZMA;
		magic = "LZMA";
		if (!have_entry)
			entry_addr = ENTRY_ADDR_LZMA;
	} else {
		fprintf(stderr, "unsupported segment type: %s\n", type_str);
		return EXIT_FAILURE;
	}

	if (!have_load)
		load_addr = entry_addr;

	if (read_file_all(in_path, &raw_buf, &raw_len) != 0)
		goto out;

	if (seg_type == SEG_TYPE_RAW || seg_type == SEG_TYPE_MZIP) {
		if (!contains_bytes(raw_buf, raw_len, cw_family_tag,
				    sizeof(cw_family_tag) - 1)) {
			size_t new_len = raw_len + 1 + trailer_len;
			uint8_t *tmp = realloc(raw_buf, new_len);

			if (!tmp) {
				fprintf(stderr, "out of memory\n");
				goto out;
			}
			raw_buf = tmp;
			raw_buf[raw_len] = '\n';
			memcpy(raw_buf + raw_len + 1, cw_trailer, trailer_len);
			raw_len = new_len;
		}
		uncomp_len = raw_len;
	}

	if (seg_type == SEG_TYPE_RAW) {
		payload = raw_buf;
		payload_len = raw_len;
		raw_buf = NULL;
	} else if (seg_type == SEG_TYPE_MZIP) {
		if (pack_mzip_payload(raw_buf, raw_len,
				      &payload, &payload_len) != 0)
			goto out;
	} else {
		if (have_uncomp) {
			uncomp_len = uncomp_override;
		} else {
			uint64_t hdr_size;

			if (raw_len < LZMA_ALONE_HDR_SIZE) {
				fprintf(stderr, "input too small for LZMA header\n");
				goto out;
			}
			hdr_size = get_le64(raw_buf + 5);
			if (hdr_size == UINT64_MAX || hdr_size > UINT32_MAX) {
				fprintf(stderr,
					"LZMA uncompressed size unknown; pass -u <size>\n");
				goto out;
			}
			uncomp_len = (size_t)hdr_size;
		}
		payload = raw_buf;
		payload_len = raw_len;
		raw_buf = NULL;
	}

	if (payload_len > UINT32_MAX || uncomp_len > UINT32_MAX) {
		fprintf(stderr, "payload exceeds 32-bit size limit\n");
		goto out;
	}

	if (seg_type == SEG_TYPE_RAW)
		mem_req = (uint32_t)uncomp_len + MEM_PAD_RAW;
	else
		mem_req = (uint32_t)uncomp_len + MEM_PAD_COMPRESSED;

	memset(hdr, 0, sizeof(hdr));
	memcpy(hdr + HDR_OFF_MAGIC, magic, 4);
	put_be32(hdr + HDR_OFF_VERSION, HEADER_VERSION);
	put_be32(hdr + HDR_OFF_ENTRY, entry_addr);
	put_be32(hdr + HDR_OFF_UNK1, 1);
	put_be32(hdr + HDR_OFF_UNK2, 1);

	put_be32(hdr + HDR_OFF_HDR_SIZE, HEADER_SIZE);
	put_be32(hdr + HDR_OFF_LOAD_ADDR, load_addr);
	put_be32(hdr + HDR_OFF_SEG_TYPE, seg_type);
	put_be32(hdr + HDR_OFF_PAYLOAD_LEN, (uint32_t)payload_len);
	put_be32(hdr + HDR_OFF_UNCOMP_LEN, (uint32_t)uncomp_len);
	put_be32(hdr + HDR_OFF_MEM_REQ, mem_req);

	seg_crc = crc16_ccitt(hdr + HDR_OFF_HDR_SIZE,
			      HEADER_SIZE - HDR_OFF_HDR_SIZE, 0);
	seg_crc = crc16_ccitt(payload, payload_len, seg_crc);
	put_be16(hdr + HDR_OFF_SEG_CRC, seg_crc);

	hdr_crc = crc16_ccitt(hdr, HDR_OFF_HDR_CRC, 0);
	put_be16(hdr + HDR_OFF_HDR_CRC, hdr_crc);

	fp = fopen(out_path, "wb");
	if (!fp) {
		fprintf(stderr, "%s: %s\n", out_path, strerror(errno));
		goto out;
	}

	if (fwrite(hdr, 1, sizeof(hdr), fp) != sizeof(hdr) ||
	    fwrite(payload, 1, payload_len, fp) != payload_len ||
	    fwrite(cw_trailer, 1, trailer_len, fp) != trailer_len) {
		fprintf(stderr, "%s: write failed\n", out_path);
		goto out;
	}

	if (fclose(fp) != 0) {
		fp = NULL;
		fprintf(stderr, "%s: close failed: %s\n",
			out_path, strerror(errno));
		goto out;
	}
	fp = NULL;
	ret = EXIT_SUCCESS;

out:
	if (fp)
		fclose(fp);
	free(raw_buf);
	free(payload);
	return ret;
}
