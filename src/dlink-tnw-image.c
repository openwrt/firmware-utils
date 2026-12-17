// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2026 Christoph Krapp <achterin@gmail.com>
 *
 * Create, decode and show firmware images for some D-Link devices whose
 * firmware is built with T&W's build system, e.g. COVR-2200. The format
 * is called "TNW_1701" in the board configuration of the GPL sources and
 * is handled by the "fwhandle" tool of the stock firmware.
 *
 * The image consists of a 0x74 byte header followed by the payload, which
 * is XORed with a key derived from the magic and the payload size (see
 * xor_payload()). All integer fields of the header are big endian, except
 * for the build time, which is little endian:
 *
 *   0x00  magic (0x031d6129)
 *   0x04  payload size
 *   0x08  image type (3: kernel)
 *   0x09  compression type (0: none), 2 bytes padding
 *   0x0c  model ID (customer ID | product ID)
 *   0x10  build time (unix timestamp)
 *   0x14  unused
 *   0x1c  firmware version (16 bytes)
 *   0x2c  SCM version (16 bytes)
 *   0x3c  config version (32 bytes)
 *   0x5c  model name (16 bytes)
 *   0x6c  CRC32 of the encoded payload
 *   0x70  sum of the signed bytes of the header up to 0x6c
 *
 * The strings are not null terminated if they fill their field. The stock
 * firmware only checks the magic, the image type and the payload CRC before
 * it writes the decoded payload to flash.
 *
 * The recovery mode of the bootloader also accepts these images, but it
 * decodes them with the magic alone as key, without the payload size, and
 * does not check the CRC. Both keys are only identical if the payload size
 * is a multiple of 2 KiB, as it is for all stock images.
 */

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TNW_MAGIC		0x031d6129
#define TNW_TYPE_KERNEL		3

#define TNW_HDR_LEN		0x74
#define TNW_OFF_MAGIC		0x00
#define TNW_OFF_SIZE		0x04
#define TNW_OFF_TYPE		0x08
#define TNW_OFF_COMPRESSION	0x09
#define TNW_OFF_MODEL_ID	0x0c
#define TNW_OFF_TIME		0x10
#define TNW_OFF_VERSION		0x1c
#define TNW_OFF_SCM		0x2c
#define TNW_OFF_CONFIG		0x3c
#define TNW_OFF_MODEL		0x5c
#define TNW_OFF_DATA_CRC	0x6c
#define TNW_OFF_HDR_SUM		0x70

#define TNW_VERSION_LEN		16
#define TNW_SCM_LEN		16
#define TNW_CONFIG_LEN		32
#define TNW_MODEL_LEN		16

/* defaults of the vendor tool, resulting in a model ID of 0xffffffff */
#define TNW_DEF_CUSTOMER_ID	0xfff00000
#define TNW_DEF_PRODUCT_ID	0x000fffff

static char *progname;

static void usage(int status)
{
	FILE *stream = (status != EXIT_SUCCESS) ? stderr : stdout;

	fprintf(stream, "Usage: %s [OPTIONS...]\n", progname);
	fprintf(stream,
"\n"
"Options:\n"
"  -i <file>       read input from the file <file>\n"
"  -o <file>       write output to the file <file>\n"
"  -d              decode an image instead of creating one\n"
"  -x              show the header of an image (no output file needed)\n"
"  -m <model>      model name, e.g. COVR-2200 (max. 16 characters)\n"
"  -v <version>    firmware version (max. 16 characters)\n"
"  -s <version>    SCM version (max. 16 characters)\n"
"  -n <version>    config version (max. 32 characters)\n"
"  -c <id>         customer ID in hex (default: %08x)\n"
"  -p <id>         product ID in hex (default: %08x)\n"
"                  the model ID is the customer ID ORed with the product ID\n"
"  -t <time>       build time as unix timestamp\n"
"                  (default: $SOURCE_DATE_EPOCH, or 0 if it is not set)\n"
"  -h              show this screen\n",
		TNW_DEF_CUSTOMER_ID, TNW_DEF_PRODUCT_ID);

	exit(status);
}

static uint32_t get_be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 |
	       (uint32_t)p[1] << 8 | p[0];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

static uint32_t crc32(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffff;
	size_t i;
	int j;

	for (i = 0; i < len; i++) {
		crc ^= buf[i];
		for (j = 0; j < 8; j++)
			crc = (crc >> 1) ^ (0xedb88320 & -(crc & 1));
	}

	return ~crc;
}

static uint32_t header_sum(const uint8_t *hdr)
{
	uint32_t sum = 0;
	int i;

	for (i = 0; i < TNW_OFF_DATA_CRC; i++)
		sum += (uint32_t)(int8_t)hdr[i];

	return sum;
}

/*
 * The vendor tool XORs every byte with the magic XORed with the payload
 * size, shifted right by the byte offset modulo 4. Only bits 0 to 10 of
 * the key are used, so the key bytes are 29 94 4a 25 for every payload
 * size that is a multiple of 2 KiB.
 */
static void xor_payload(uint8_t *buf, uint32_t len)
{
	uint32_t key = TNW_MAGIC ^ len;
	uint32_t i;

	for (i = 0; i < len; i++)
		buf[i] ^= key >> (i % 4);
}

/* like the vendor tool: copy at most len bytes, no null byte if it fits */
static void put_string(uint8_t *field, size_t len, const char *str,
		       const char *name)
{
	size_t n = strlen(str);

	if (n > len) {
		fprintf(stderr, "warning: %s truncated to %zu characters\n",
			name, len);
		n = len;
	}

	memcpy(field, str, n);
}

static int parse_u32(const char *str, int base, uint32_t *val)
{
	unsigned long v;
	char *end;

	/* strtoul() would accept leading whitespace and a sign */
	if (!(base == 16 ? isxdigit((unsigned char)*str) :
			   isdigit((unsigned char)*str)))
		return -1;

	errno = 0;
	v = strtoul(str, &end, base);
	if (errno || end == str || *end || v > UINT32_MAX)
		return -1;

	*val = v;

	return 0;
}

static uint8_t *read_file(const char *name, size_t *len)
{
	uint8_t *buf;
	FILE *f;
	long size;

	f = fopen(name, "rb");
	if (!f) {
		fprintf(stderr, "failed to open %s: %s\n", name, strerror(errno));
		return NULL;
	}

	if (fseek(f, 0, SEEK_END) || (size = ftell(f)) < 0 ||
	    fseek(f, 0, SEEK_SET)) {
		fprintf(stderr, "failed to get the size of %s\n", name);
		fclose(f);
		return NULL;
	}

	/* reserve room for the header in front of the data */
	buf = malloc(TNW_HDR_LEN + size);
	if (!buf) {
		fprintf(stderr, "failed to allocate memory\n");
		fclose(f);
		return NULL;
	}

	if (fread(buf + TNW_HDR_LEN, 1, size, f) != (size_t)size) {
		fprintf(stderr, "failed to read %s\n", name);
		free(buf);
		fclose(f);
		return NULL;
	}

	fclose(f);
	*len = size;

	return buf;
}

static int write_file(const char *name, const uint8_t *buf, size_t len)
{
	FILE *f;

	f = fopen(name, "wb");
	if (!f) {
		fprintf(stderr, "failed to open %s: %s\n", name, strerror(errno));
		return -1;
	}

	if (fwrite(buf, 1, len, f) != len) {
		fprintf(stderr, "failed to write %s\n", name);
		fclose(f);
		return -1;
	}

	if (fclose(f)) {
		fprintf(stderr, "failed to write %s\n", name);
		return -1;
	}

	return 0;
}

struct tnw_info {
	const char *model;
	const char *version;
	const char *scm;
	const char *config;
	uint32_t customer_id;
	uint32_t product_id;
	uint32_t time;
};

static int encode(uint8_t *buf, size_t len, const struct tnw_info *info)
{
	uint8_t *hdr = buf;

	if (!len) {
		fprintf(stderr, "input file is empty\n");
		return -1;
	}

	if (len > UINT32_MAX) {
		fprintf(stderr, "input file too large\n");
		return -1;
	}

	if (len % 2048)
		fprintf(stderr, "warning: payload size is not a multiple of 2 KiB, "
			"the recovery mode of the bootloader will not decode "
			"the image correctly\n");

	xor_payload(buf + TNW_HDR_LEN, len);

	memset(hdr, 0, TNW_HDR_LEN);
	put_be32(hdr + TNW_OFF_MAGIC, TNW_MAGIC);
	put_be32(hdr + TNW_OFF_SIZE, len);
	hdr[TNW_OFF_TYPE] = TNW_TYPE_KERNEL;
	put_be32(hdr + TNW_OFF_MODEL_ID, info->customer_id | info->product_id);
	put_le32(hdr + TNW_OFF_TIME, info->time);
	put_string(hdr + TNW_OFF_VERSION, TNW_VERSION_LEN, info->version,
		   "firmware version");
	put_string(hdr + TNW_OFF_SCM, TNW_SCM_LEN, info->scm, "SCM version");
	put_string(hdr + TNW_OFF_CONFIG, TNW_CONFIG_LEN, info->config,
		   "config version");
	put_string(hdr + TNW_OFF_MODEL, TNW_MODEL_LEN, info->model,
		   "model name");
	put_be32(hdr + TNW_OFF_DATA_CRC, crc32(buf + TNW_HDR_LEN, len));
	put_be32(hdr + TNW_OFF_HDR_SUM, header_sum(hdr));

	return 0;
}

static int check_header(const uint8_t *hdr, size_t len)
{
	uint32_t size;

	if (len < TNW_HDR_LEN) {
		fprintf(stderr, "input file too small\n");
		return -1;
	}

	if (get_be32(hdr + TNW_OFF_MAGIC) != TNW_MAGIC) {
		fprintf(stderr, "invalid magic\n");
		return -1;
	}

	if (hdr[TNW_OFF_TYPE] != TNW_TYPE_KERNEL) {
		fprintf(stderr, "unsupported image type %u\n",
			hdr[TNW_OFF_TYPE]);
		return -1;
	}

	size = get_be32(hdr + TNW_OFF_SIZE);
	if (!size) {
		fprintf(stderr, "empty payload\n");
		return -1;
	}

	if (size != len - TNW_HDR_LEN) {
		fprintf(stderr, "payload size mismatch (header: %u, file: %zu)\n",
			size, len - TNW_HDR_LEN);
		return -1;
	}

	/* not checked by the vendor tool either */
	if (get_be32(hdr + TNW_OFF_HDR_SUM) != header_sum(hdr))
		fprintf(stderr, "warning: header checksum mismatch\n");

	if (get_be32(hdr + TNW_OFF_DATA_CRC) != crc32(hdr + TNW_HDR_LEN, size)) {
		fprintf(stderr, "payload CRC mismatch\n");
		return -1;
	}

	return 0;
}

static int decode(uint8_t *img, size_t len)
{
	if (check_header(img, len))
		return -1;

	xor_payload(img + TNW_HDR_LEN, len - TNW_HDR_LEN);

	return 0;
}

static void print_string(const char *name, const uint8_t *field, size_t len)
{
	size_t i;

	printf("%-18s", name);
	for (i = 0; i < len && field[i]; i++)
		putchar(isprint(field[i]) ? field[i] : '.');
	putchar('\n');
}

static int show_header(const uint8_t *hdr, size_t len)
{
	uint32_t build_time;
	char date[32] = "";
	struct tm *tm;
	time_t t;

	if (len < TNW_HDR_LEN) {
		fprintf(stderr, "input file too small\n");
		return -1;
	}

	build_time = get_le32(hdr + TNW_OFF_TIME);
	t = build_time;
	tm = gmtime(&t);
	if (tm)
		strftime(date, sizeof(date), " (%Y-%m-%d %H:%M:%S UTC)", tm);

	printf("%-18s0x%08x\n", "Magic:", get_be32(hdr + TNW_OFF_MAGIC));
	printf("%-18s%u\n", "Payload size:", get_be32(hdr + TNW_OFF_SIZE));
	printf("%-18s%u\n", "Image type:", hdr[TNW_OFF_TYPE]);
	printf("%-18s%u\n", "Compression:", hdr[TNW_OFF_COMPRESSION]);
	printf("%-18s0x%08x\n", "Model ID:", get_be32(hdr + TNW_OFF_MODEL_ID));
	printf("%-18s%u%s\n", "Build time:", build_time, date);
	print_string("Firmware version:", hdr + TNW_OFF_VERSION, TNW_VERSION_LEN);
	print_string("SCM version:", hdr + TNW_OFF_SCM, TNW_SCM_LEN);
	print_string("Config version:", hdr + TNW_OFF_CONFIG, TNW_CONFIG_LEN);
	print_string("Model name:", hdr + TNW_OFF_MODEL, TNW_MODEL_LEN);
	printf("%-18s0x%08x\n", "Payload CRC32:",
	       get_be32(hdr + TNW_OFF_DATA_CRC));
	printf("%-18s0x%08x\n", "Header checksum:",
	       get_be32(hdr + TNW_OFF_HDR_SUM));

	return check_header(hdr, len);
}

int main(int argc, char *argv[])
{
	struct tnw_info info = {
		.model = "",
		.version = "",
		.scm = "",
		.config = "",
		.customer_id = TNW_DEF_CUSTOMER_ID,
		.product_id = TNW_DEF_PRODUCT_ID,
		.time = 0,
	};
	const char *ifn = NULL, *ofn = NULL;
	bool do_decode = false, do_show = false, time_set = false;
	const char *epoch;
	uint8_t *buf;
	size_t len;
	int ret;

	progname = argv[0];

	while (1) {
		int c;

		c = getopt(argc, argv, "i:o:dxm:v:s:n:c:p:t:h");
		if (c == -1)
			break;

		switch (c) {
		case 'i':
			ifn = optarg;
			break;
		case 'o':
			ofn = optarg;
			break;
		case 'd':
			do_decode = true;
			break;
		case 'x':
			do_show = true;
			break;
		case 'm':
			info.model = optarg;
			break;
		case 'v':
			info.version = optarg;
			break;
		case 's':
			info.scm = optarg;
			break;
		case 'n':
			info.config = optarg;
			break;
		case 'c':
			if (parse_u32(optarg, 16, &info.customer_id)) {
				fprintf(stderr, "invalid customer ID %s\n", optarg);
				usage(EXIT_FAILURE);
			}
			break;
		case 'p':
			if (parse_u32(optarg, 16, &info.product_id)) {
				fprintf(stderr, "invalid product ID %s\n", optarg);
				usage(EXIT_FAILURE);
			}
			break;
		case 't':
			if (parse_u32(optarg, 10, &info.time)) {
				fprintf(stderr, "invalid build time %s\n", optarg);
				usage(EXIT_FAILURE);
			}
			time_set = true;
			break;
		case 'h':
			usage(EXIT_SUCCESS);
			break;
		default:
			usage(EXIT_FAILURE);
			break;
		}
	}

	if (optind != argc) {
		fprintf(stderr, "unexpected argument %s\n", argv[optind]);
		usage(EXIT_FAILURE);
	}

	if (do_decode && do_show) {
		fprintf(stderr, "-d and -x cannot be used together\n");
		usage(EXIT_FAILURE);
	}

	if (!ifn || (!ofn && !do_show)) {
		fprintf(stderr, "no input or output file specified\n");
		usage(EXIT_FAILURE);
	}

	/* only needed, and only checked, when creating an image without -t */
	epoch = getenv("SOURCE_DATE_EPOCH");
	if (!do_decode && !do_show && !time_set && epoch && *epoch &&
	    parse_u32(epoch, 10, &info.time)) {
		fprintf(stderr, "invalid SOURCE_DATE_EPOCH\n");
		return EXIT_FAILURE;
	}

	buf = read_file(ifn, &len);
	if (!buf)
		return EXIT_FAILURE;

	/* when showing or decoding, the image starts behind the header room */
	if (do_show) {
		ret = show_header(buf + TNW_HDR_LEN, len);
	} else if (do_decode) {
		ret = decode(buf + TNW_HDR_LEN, len);
		if (!ret)
			ret = write_file(ofn, buf + 2 * TNW_HDR_LEN,
					 len - TNW_HDR_LEN);
	} else {
		ret = encode(buf, len, &info);
		if (!ret)
			ret = write_file(ofn, buf, TNW_HDR_LEN + len);
	}

	free(buf);

	return ret ? EXIT_FAILURE : EXIT_SUCCESS;
}
