// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * jbootimage - build a jboot (AMIT "ZXL6") record-format migration image
 *              for the Zyxel LTE3301-M209/Q222.
 *
 * Copyright (C) 2026 André Valentin <avalentin@marcant.net>
 *
 * The jboot record header follows the 80-byte AUH layout of the D-Link
 * mkdlinkfw tool (struct auh_header in mkdlinkfw.c, which is private to that
 * file; the fields are written here by offset). Only jboot_checksum() and the
 * AUH constants are shared, from mkdlinkfw-lib. Two things are specific to
 * the Zyxel variant and are added here:
 *
 *   - the header scramble the Zyxel recovery loader expects (mkdlinkfw
 *     leaves the D-Link "derange" field at 0, i.e. unscrambled);
 *   - the migration layout: a raw U-Boot record targeting flash offset 0
 *     plus raw kernel/rootfs records at the firmware offset, with the
 *     U-Boot record written last so an aborted upload leaves the device
 *     recoverable. mkdlinkfw only produces the D-Link factory layout
 *     (kernel wrapped in STAG/SCH2 into the firmware partition).
 *
 * The record stream is: [80-byte record][data] ... . Each record carries
 * erase_start/length and data_offset/length; the loader writes the data to
 * data_offset + flash_base. Build with family member (FMID) 0xffff so the
 * loader skips its device-FMID match and accepts the migration image.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>

#include "mkdlinkfw-lib.h"

/* referenced by the ERR/ERRS macros in mkdlinkfw-lib.h */
char *progname;

#define REC_SIZE	AUH_SIZE		/* 80 == 0x50 */
#define SCRAMBLE_SEED	0x1234

/* record section types (field +0x46) */
#define SEC_TYPE_KERNEL	0x04
#define SEC_TYPE_ROOTFS	0x08

static inline void put_le16(uint8_t *p, uint16_t v)
{
	p[0] = v & 0xff;
	p[1] = (v >> 8) & 0xff;
}

static inline void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = v & 0xff;
	p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff;
	p[3] = (v >> 24) & 0xff;
}

static inline uint32_t get_le32(const uint8_t *p)
{
	return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * The loader's keystream generator ("aba0"): three LCG steps per output
 * word, output assembled from the high halves. Advances *state.
 */
static uint32_t prng(uint32_t *state)
{
	uint32_t x, y, z, a, b, c;

	x = (*state * 0x41c64e6dU + 0x3039U);
	y = (x * 0x41c64e6dU + 0x3039U);
	z = (y * 0x41c64e6dU + 0x3039U);
	*state = z;

	a = (x >> 16) & 0x7ff;
	b = (y >> 16) & 0x3ff;
	c = (z >> 16) & 0x3ff;

	return c | ((b ^ (a << 10)) << 10);
}

/*
 * Scramble an 80-byte plaintext record into out[] the way the loader's
 * descrambler (adf8/ac90) consumes it: the descramble marker 0x81 goes into
 * byte 4, bytes 0x0d/0x1b carry the wanted plaintext of bytes 4/5, the seed
 * goes into bytes 6..7 and plaintext bytes 6..7 travel at 0x4e..0x4f (the
 * descrambler swaps the two pairs back), then the 18 words from offset 8,
 * 0x4e..0x4f included, are XORed with a CBC-like keystream.
 */
static void scramble(const uint8_t *plain, uint8_t *out)
{
	uint32_t state = SCRAMBLE_SEED;
	uint32_t k;
	int i;

	memcpy(out, plain, REC_SIZE);

	out[4] = 0x81;
	out[0xd] = plain[4];
	out[0x1b] = plain[5];
	out[6] = (SCRAMBLE_SEED >> 8) & 0xff;
	out[7] = SCRAMBLE_SEED & 0xff;
	out[0x4e] = plain[6];
	out[0x4f] = plain[7];

	k = prng(&state);
	for (i = 0; i < 18; i++) {
		uint8_t *p = out + 8 + i * 4;
		uint32_t w = get_le32(p);	/* plaintext */
		uint32_t cw = k ^ w;		/* ciphertext */

		put_le32(p, cw);
		k = prng(&state) ^ cw;		/* chain with the ciphertext */
	}
}

/*
 * 16-bit end-around-carry sum over the whole record must equal 0xffff.
 * jboot_checksum() from the shared lib implements exactly that fold; for an
 * 80-byte (even) record there is no odd-byte tail, so the result matches a
 * plain 40-word sum.
 */
static uint16_t rec_csum(const uint8_t *rec)
{
	return jboot_checksum(0, (uint16_t *)rec, REC_SIZE);
}

static void build_record(uint8_t *out, uint32_t erase_start, uint32_t erase_length,
			 uint32_t data_offset, uint32_t data_length,
			 uint8_t type, uint8_t flags, uint16_t fm)
{
	uint8_t p[REC_SIZE];
	uint16_t filler;

	memset(p, 0, sizeof(p));
	memcpy(p, "ZXL6", 4);
	p[4] = 0x45;			/* final plaintext byte 4 (via scramble) */
	p[0x1a] = 0x01;			/* PV */
	put_le32(p + 0x20, erase_start);
	put_le32(p + 0x24, erase_length);
	put_le32(p + 0x28, data_offset);
	put_le32(p + 0x2c, data_length);
	put_le16(p + 0x40, AUH_HDR_ID);	/* 0x4842 */
	p[0x42] = AUH_HDR_VER;		/* 0x02 */
	p[0x46] = type;
	p[0x47] = flags;
	put_le16(p + 0x4c, fm);
	/* seed, byte-swapped, where the descrambler leaves it */
	p[0x4e] = (SCRAMBLE_SEED >> 8) & 0xff;
	p[0x4f] = SCRAMBLE_SEED & 0xff;

	/*
	 * The loader wants the end-around-carry sum of the plaintext record to
	 * be 0xffff. With the word at 0x0e still 0 the sum is S, and storing
	 * ~S there makes it S + ~S = 0xffff. The sum runs over host-order
	 * words, so the filler is stored in host order as well; a sum of
	 * 0xffff is the same in either byte order.
	 *
	 * 0x0e is image_checksum in mkdlinkfw's AUH header, where it carries
	 * the checksum of the data. The Zyxel loader does not compare it with
	 * the data: its record check, reverse-engineered from the jboot of an
	 * LTE3301-M209, tests only this sum, the header id and version, the
	 * byte at 0x47 and the FMID, and images built this way were accepted
	 * (CAS 8000) and installed by the vendor recovery of an LTE3301-M209
	 * and an LTE3301-Q222. A data checksum at 0x0e with the filler in a
	 * reserved word has not been tried on a device.
	 */
	filler = ~rec_csum(p);
	memcpy(p + 0x0e, &filler, sizeof(filler));

	scramble(p, out);
}

/*
 * Strict number parsing: the whole argument must be a number (base prefix
 * allowed, no sign) that fits into max. A silently accepted "-O foo" would
 * be offset 0, i.e. the kernel written over the bootloader.
 */
static int parse_num(const char *opt, const char *arg, uint32_t max,
		     uint32_t *val)
{
	unsigned long long v;
	char *end;

	/* strtoull() would also take a sign or leading white space */
	if (!isdigit((unsigned char)*arg))
		goto bad;
	errno = 0;
	v = strtoull(arg, &end, 0);
	if (*end || errno || v > max) {
bad:
		ERR("invalid value for -%s: '%s' (0..0x%x)", opt, arg, max);
		return -1;
	}
	*val = v;
	return 0;
}

static uint8_t *read_file(const char *name, uint32_t *len)
{
	struct file_info fi = { .file_name = (char *)name };
	uint8_t *buf;

	if (get_file_stat(&fi))
		return NULL;
	buf = malloc(fi.file_size);
	if (!buf) {
		ERR("out of memory for %s", name);
		return NULL;
	}
	if (read_to_buf(&fi, (char *)buf)) {
		free(buf);
		return NULL;
	}
	*len = fi.file_size;
	return buf;
}

static void usage(int status)
{
	fprintf(stderr,
		"Usage: %s -u <u-boot> -c <kernel+rootfs> -s <kernel-size> "
		"-f <fmid> -O <fw-offset> -o <out>\n"
		"\n"
		"  -u <file>   raw bootloader image, written to flash offset 0\n"
		"  -c <file>   concatenated kernel+rootfs for the firmware area\n"
		"  -s <size>   split offset inside -c between kernel and rootfs\n"
		"  -f <fmid>   family member id (use 0xffff for a migration image)\n"
		"  -O <off>    firmware flash offset the kernel/rootfs go to\n"
		"  -o <file>   output image\n",
		progname);
	exit(status);
}

int main(int argc, char *argv[])
{
	const char *uboot = NULL, *combo = NULL, *out = NULL;
	uint32_t ksize, fw_off, fm;
	int have_s = 0, have_O = 0, have_f = 0;
	uint8_t *ub_d = NULL, *combo_d = NULL, rec[REC_SIZE];
	int ret = EXIT_FAILURE;
	uint32_t ub_len, combo_len;
	struct stat st;
	FILE *fp;
	int c;

	progname = argv[0];

	while ((c = getopt(argc, argv, "u:c:s:f:O:o:h")) != -1) {
		switch (c) {
		case 'u':
			uboot = optarg;
			break;
		case 'c':
			combo = optarg;
			break;
		case 's':
			if (parse_num("s", optarg, UINT32_MAX, &ksize))
				return EXIT_FAILURE;
			have_s = 1;
			break;
		case 'f':
			if (parse_num("f", optarg, UINT16_MAX, &fm))
				return EXIT_FAILURE;
			have_f = 1;
			break;
		case 'O':
			if (parse_num("O", optarg, UINT32_MAX, &fw_off))
				return EXIT_FAILURE;
			have_O = 1;
			break;
		case 'o':
			out = optarg;
			break;
		case 'h':
			usage(EXIT_SUCCESS);
			break;
		default:
			usage(EXIT_FAILURE);
		}
	}

	if (!uboot || !combo || !out || !have_s || !have_O || !have_f)
		usage(EXIT_FAILURE);

	ub_d = read_file(uboot, &ub_len);
	combo_d = read_file(combo, &combo_len);
	if (!ub_d || !combo_d)
		goto out;
	if (ksize > combo_len) {
		ERR("kernel size 0x%x exceeds -c file size 0x%x", ksize, combo_len);
		goto out;
	}
	if (combo_len > UINT32_MAX - fw_off) {
		ERR("-c file of 0x%x bytes at 0x%x runs past 4 GiB", combo_len, fw_off);
		goto out;
	}
	/* record 3 would overwrite the start of the kernel from record 1 */
	if (ub_len > fw_off) {
		ERR("u-boot size 0x%x exceeds the firmware offset 0x%x", ub_len, fw_off);
		goto out;
	}

	fp = fopen(out, "wb");
	if (!fp) {
		ERRS("cannot open %s", out);
		goto out;
	}

	/*
	 * Order matters: the U-Boot record (flash offset 0) comes last so an
	 * aborted upload never touches the bootloader sector.
	 */
	/* record 1: kernel -> fw_off */
	build_record(rec, fw_off, ksize, fw_off, ksize, SEC_TYPE_KERNEL, 0, fm);
	fwrite(rec, 1, REC_SIZE, fp);
	fwrite(combo_d, 1, ksize, fp);

	/*
	 * record 2: rootfs (and any inter-section padding) -> right behind it.
	 *
	 * Its erase_start is only sector-aligned if the kernel size is, and the
	 * image recipe passes the unpadded kernel size, so the kernel tail and
	 * the start of this record share a flash sector. How the loader
	 * handles that sector has not been traced in its code, but it keeps
	 * the kernel tail: an image built this way was installed through the
	 * vendor recovery of an LTE3301-M209, which then booted the kernel, a
	 * FIT whose hashes U-Boot verifies, from flash.
	 */
	build_record(rec, fw_off + ksize, combo_len - ksize,
		     fw_off + ksize, combo_len - ksize, SEC_TYPE_ROOTFS, 0, fm);
	fwrite(rec, 1, REC_SIZE, fp);
	fwrite(combo_d + ksize, 1, combo_len - ksize, fp);

	/* record 3: U-Boot -> flash offset 0 */
	build_record(rec, 0, ub_len, 0, ub_len, SEC_TYPE_KERNEL, 0, fm);
	fwrite(rec, 1, REC_SIZE, fp);
	fwrite(ub_d, 1, ub_len, fp);

	/*
	 * A short write leaves a truncated image that must not be flashed. It is
	 * emptied through the open stream, so whatever the name pointed to when
	 * it was opened is what gets emptied, and the name is removed only if it
	 * is a regular file itself: never a device node such as /dev/full, and
	 * not a symlink, whose target is already empty then.
	 */
	if (fflush(fp) || ferror(fp)) {
		ERR("error writing %s", out);
		if (!fstat(fileno(fp), &st) && S_ISREG(st.st_mode)) {
			if (ftruncate(fileno(fp), 0))
				ERRS("cannot empty %s", out);
			if (!lstat(out, &st) && S_ISREG(st.st_mode))
				remove(out);
		}
		fclose(fp);
		goto out;
	}
	if (fclose(fp)) {
		ERRS("error writing %s", out);
		if (!lstat(out, &st) && S_ISREG(st.st_mode))
			remove(out);
		goto out;
	}

	DBG("%s: u-boot %u, kernel %u, rootfs %u, fw-offset 0x%x",
	    out, ub_len, ksize, combo_len - ksize, fw_off);
	ret = EXIT_SUCCESS;
out:
	free(ub_d);
	free(combo_d);
	return ret;
}
