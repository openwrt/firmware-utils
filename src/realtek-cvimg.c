// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tool to convert ELF image to be the AP downloadable binary
 * Copyright (C) 2009 David Hsu <davidhsu@realtek.com.tw>
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * Image header definitions, taken from the vendor apmib.h.  The signatures
 * are the ones it selects for CONFIG_RTL_8198.
 */
#define BOOT_HEADER ((char *)"boot")
#define ROOT_HEADER ((char *)"r6cr")
#define FW_HEADER_WITH_ROOT ((char *)"cr6c")
#define FW_HEADER ((char *)"cs6c")

#define SIGNATURE_LEN 4
#define SIZE_OF_SQFS_SUPER_BLOCK 640
#define JFFS2_ENDMARK_LEN 4

#define EI_NIDENT 16
#define EI_CLASS 4
#define EI_DATA 5
#define ELFCLASS32 1
#define ELFDATA2MSB 2

#pragma pack(push, 1)
typedef struct img_header {
	unsigned char signature[SIGNATURE_LEN];
	uint32_t startAddr;
	uint32_t burnAddr;
	uint32_t len;
} IMG_HEADER_T, *IMG_HEADER_Tp;
#pragma pack(pop)

_Static_assert(sizeof(IMG_HEADER_T) == 16, "unexpected cvimg header size");

/* 32-bit ELF base types. */
typedef uint32_t Elf32_Addr;
typedef uint16_t Elf32_Half;
typedef uint32_t Elf32_Off;
typedef uint32_t Elf32_Word;

typedef struct elf32_hdr {
	unsigned char e_ident[EI_NIDENT];
	Elf32_Half e_type;
	Elf32_Half e_machine;
	Elf32_Word e_version;
	Elf32_Addr e_entry; /* Entry point */
	Elf32_Off e_phoff;
	Elf32_Off e_shoff;
	Elf32_Word e_flags;
	Elf32_Half e_ehsize;
	Elf32_Half e_phentsize;
	Elf32_Half e_phnum;
	Elf32_Half e_shentsize;
	Elf32_Half e_shnum;
	Elf32_Half e_shstrndx;
} Elf32_Ehdr;

_Static_assert(sizeof(Elf32_Ehdr) == 52, "unexpected ELF32 header size");

#define DEFAULT_BASE_ADDR 0x80000000

static uint16_t calculateChecksum(const void *data, size_t len);
static uint32_t calculate_long_checksum(const void *data, size_t len);

static uint32_t calculate_long_checksum(const void *data, size_t len)
{
	const unsigned char *buf = data;
	uint32_t sum = 0;
	size_t i;

	for (i = 0; i + 3 < len; i += 4)
		sum += ((uint32_t)buf[i] << 24) |
		       ((uint32_t)buf[i + 1] << 16) |
		       ((uint32_t)buf[i + 2] << 8) |
		       buf[i + 3];

	return ~sum + 1;
}

static uint16_t calculateChecksum(const void *data, size_t len)
{
	const unsigned char *buf = data;
	uint16_t sum = 0;
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (uint16_t)((buf[i] << 8) | buf[i + 1]);

	if (len & 1)
		sum += (uint16_t)(buf[len - 1] << 8);

	return ~sum + 1;
}

static uint32_t extractStartAddr(const char *filename)
{
	static const unsigned char elf_magic[4] = { 0x7f, 'E', 'L', 'F' };
	Elf32_Ehdr hdr;
	int fh;

	fh = open(filename, O_RDONLY);
	if (fh == -1) {
		fprintf(stderr, "Cannot open ELF file %s\n", filename);
		exit(1);
	}
	if (read(fh, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
		fprintf(stderr, "Cannot read ELF header from %s\n", filename);
		close(fh);
		exit(1);
	}
	close(fh);

	if (memcmp(hdr.e_ident, elf_magic, sizeof(elf_magic)) != 0 ||
	    hdr.e_ident[EI_CLASS] != ELFCLASS32 ||
	    hdr.e_ident[EI_DATA] != ELFDATA2MSB) {
		fprintf(stderr, "%s is not a 32-bit big-endian ELF image\n",
			filename);
		exit(1);
	}

	return ntohl(hdr.e_entry);
}

static void printf_usage(void)
{
	fprintf(stderr, "Version: 1.1\n");
	fprintf(stderr, "Usage: realtek-cvimg root|linux|linux-ro|boot <input> <output> <start-addr> <burn-addr>\n");
	fprintf(stderr, "       realtek-cvimg signature <input> <output> <start-addr> <burn-addr> <signature>\n");
	fprintf(stderr, "       realtek-cvimg vmlinux <input> <output>\n");
	fprintf(stderr, "       realtek-cvimg vmlinuxhdr <input> <output> <elf-input>\n");
	fprintf(stderr, "       realtek-cvimg size_chk <input> <start-addr>\n");
	fprintf(stderr, "       realtek-cvimg fix_chksum <input> <output>\n");
	fprintf(stderr, "<signature>: user-specified signature (4 characters)\n");
}

static uint32_t parse_addr(const char *str)
{
	char *end;
	unsigned long val;

	errno = 0;
	val = strtoul(str, &end, 16);
	if (errno != 0 || end == str || *end != '\0' || val > UINT32_MAX) {
		fprintf(stderr, "Invalid address: %s\n", str);
		printf_usage();
		exit(1);
	}

	return (uint32_t)val;
}

static int rtk_fix_4k_chk(const char *inputFile, const char *outFile)
{
	struct stat status;
	char *buf;
	int fh, size;
	IMG_HEADER_Tp pHeader;
	uint16_t checksum = 0;
	uint32_t old_linx_len = 0;

	if (stat(inputFile, &status) < 0) {
		fprintf(stderr, "Can't stat file! [%s]\n", inputFile);
		exit(1);
	}
	if (status.st_size > INT_MAX) {
		fprintf(stderr, "Input file too large! [%s]\n", inputFile);
		exit(1);
	}

	// decide output size , current , stat+(checksum)
	size = status.st_size;
	if (size < (int)(sizeof(IMG_HEADER_T) + JFFS2_ENDMARK_LEN +
			 sizeof(checksum))) {
		fprintf(stderr, "Input file too small! [%s]\n", inputFile);
		exit(1);
	}

	buf = malloc(size);
	if (buf == NULL) {
		fprintf(stderr, "Malloc buffer failed!\n");
		exit(1);
	}
	memset(buf, '\0', size);

	pHeader = (IMG_HEADER_Tp)buf;

	fh = open(inputFile, O_RDONLY);
	if (fh == -1) {
		fprintf(stderr, "Open input file error! [%s]\n", inputFile);
		free(pHeader);
		exit(1);
	}
	lseek(fh, 0L, SEEK_SET);

	if (read(fh, buf, status.st_size) != status.st_size) {
		fprintf(stderr, "Read file error! [%s]\n", inputFile);
		close(fh);
		free(pHeader);
		exit(1);
	}
	close(fh);

	// update  len(not include jffs2 endmark)
	old_linx_len = ntohl(pHeader->len);
	if (old_linx_len < 2 || (old_linx_len & 1) ||
	    old_linx_len > (uint32_t)(size - (int)sizeof(IMG_HEADER_T) -
				      JFFS2_ENDMARK_LEN)) {
		fprintf(stderr, "Invalid image length in header! [%s]\n",
			inputFile);
		free(pHeader);
		exit(1);
	}
	pHeader->len = htonl((uint32_t)(size - (int)sizeof(IMG_HEADER_T) -
					JFFS2_ENDMARK_LEN));

	// erase old chksum
	*((uint16_t *)&buf[sizeof(IMG_HEADER_T) + old_linx_len -
			   sizeof(checksum)]) = 0;

	// add new chksum
	checksum = htons(calculateChecksum(
		buf + sizeof(IMG_HEADER_T),
		(size_t)(size - (int)sizeof(IMG_HEADER_T) - JFFS2_ENDMARK_LEN)));
	*((uint16_t *)&buf[sizeof(IMG_HEADER_T) + old_linx_len -
			   sizeof(checksum)]) = checksum;

	// write to new file
	fh = open(outFile, O_WRONLY | O_CREAT | O_TRUNC, 0666);
	if (fh == -1) {
		fprintf(stderr, "Create output file error! [%s]\n", outFile);
		free(pHeader);
		exit(1);
	}
	if (write(fh, pHeader, size) != size) {
		fprintf(stderr, "Write output file error! [%s]\n", outFile);
		close(fh);
		free(pHeader);
		exit(1);
	}
	if (close(fh) != 0) {
		fprintf(stderr, "Write output file error! [%s]\n", outFile);
		free(pHeader);
		exit(1);
	}

	printf("Generate 4k alignment image(with jffs2 end mark)successfully, length=%d, checksum=0x%x\n",
	       (int)ntohl(pHeader->len), (unsigned int)ntohs(checksum));

	free(pHeader);

	return 0;
}

int main(int argc, char **argv)
{
	const char *inFile = NULL, *outFile = NULL;
	int fh, size;
	struct stat status;
	char *buf;
	IMG_HEADER_Tp pHeader;
	uint32_t startAddr = 0;
	uint32_t burnAddr = 0;
	uint16_t checksum = 0;
	int is_vmlinux = 0;
	int is_vmlinuxhdr = 0;
	int is_signature = 0;
	uint32_t lchecksum, padding_len = 0;
	uint32_t start_addr = 0;

	if (argc == 4 && !strcmp(argv[1], "size_chk")) {
		uint64_t total_size;

		inFile = argv[2];
		startAddr = parse_addr(argv[3]);
		if (startAddr < DEFAULT_BASE_ADDR) {
			fprintf(stderr, "Start address 0x%08x is below base address 0x%08x\n",
				(unsigned int)startAddr,
				(unsigned int)DEFAULT_BASE_ADDR);
			exit(1);
		}
		if (stat(inFile, &status) < 0) {
			fprintf(stderr, "Can't stat file! [%s]\n", inFile);
			exit(1);
		}
		printf("==============================================\n");
		printf("Summary ==>\n");
		printf("Image loading  addr          :0x%08x\n",
		       (unsigned int)startAddr);
		printf("Image decompress end addr    :0x%08x\n",
		       (unsigned int)(DEFAULT_BASE_ADDR +
				      (uint32_t)status.st_size));

		total_size = (uint64_t)startAddr - DEFAULT_BASE_ADDR;

		if ((uint64_t)status.st_size > total_size) {
			fprintf(stderr, "Error: kernel image decompression will overwrite the load image\n");
			exit(1);
		}
		printf("Available size               :0x%08x\n",
		       (unsigned int)(total_size - (uint64_t)status.st_size));

		exit(0);
	}

	if (argc == 4 && !strcmp(argv[1], "fix_chksum")) {
		rtk_fix_4k_chk(argv[2], argv[3]);
		return 0;
	}

	if (argc == 4 && !strcmp(argv[1], "vmlinux"))
		is_vmlinux = 1;

	if (argc == 5 && !strcmp(argv[1], "vmlinuxhdr")) {
		is_vmlinuxhdr = 1;
		start_addr = extractStartAddr(argv[4]);
	}

	if (argc > 1 && !strcmp(argv[1], "signature")) {
		is_signature = 1;
		if (argc != 7) {
			printf_usage();
			exit(1);
		}
	}

	// parse input arguments
	if (argc != 6 && !is_vmlinux && !is_vmlinuxhdr && !is_signature) {
		printf_usage();
		exit(1);
	}

	inFile = argv[2];
	outFile = argv[3];

	if (!is_vmlinux && !is_vmlinuxhdr) {
		startAddr = parse_addr(argv[4]);
		burnAddr = parse_addr(argv[5]);
	}
	// check input file and allocate buffer
	if (stat(inFile, &status) < 0) {
		fprintf(stderr, "Can't stat file! [%s]\n", inFile);
		exit(1);
	}
	if (status.st_size > INT_MAX - 64) {
		fprintf(stderr, "Input file too large! [%s]\n", inFile);
		exit(1);
	}

	if (is_vmlinuxhdr) {
		size = status.st_size + sizeof(padding_len) +
		       sizeof(lchecksum) + sizeof(start_addr);
		padding_len = 4 - (size % 4);
		size += padding_len;
	} else if (!is_vmlinux) {
		size = status.st_size + sizeof(IMG_HEADER_T) + sizeof(checksum);
		if (size % 2)
			size++; // pad
	} else {
		size = status.st_size + sizeof(padding_len) + sizeof(lchecksum);
		padding_len = 4 - (size % 4);
		size += padding_len;
	}

	buf = malloc(size);
	if (buf == NULL) {
		fprintf(stderr, "Malloc buffer failed!\n");
		exit(1);
	}
	memset(buf, '\0', size);
	pHeader = (IMG_HEADER_Tp)buf;

	if (is_vmlinuxhdr)
		buf += 8; // skip padding-length field and start-address field
	else if (!is_vmlinux)
		buf += sizeof(IMG_HEADER_T);
	else
		buf += 4; // skip padding-length field

	// Read data and generate header
	fh = open(inFile, O_RDONLY);
	if (fh == -1) {
		fprintf(stderr, "Open input file error! [%s]\n", inFile);
		free(pHeader);
		exit(1);
	}
	lseek(fh, 0L, SEEK_SET);
	if (read(fh, buf, status.st_size) != status.st_size) {
		fprintf(stderr, "Read file error! [%s]\n", inFile);
		close(fh);
		free(pHeader);
		exit(1);
	}
	close(fh);

	if (is_vmlinuxhdr) {
		*((uint32_t *)pHeader) = htonl(padding_len);
		*((uint32_t *)((char *)pHeader + 4)) = htonl(start_addr);
		lchecksum = htonl(calculate_long_checksum(buf, size - 12));
		memcpy(&buf[size - 12], &lchecksum, 4);
	} else if (!is_vmlinux) {
		if (!strcmp("root", argv[1]))
			memcpy(pHeader->signature, ROOT_HEADER, SIGNATURE_LEN);
		else if (!strcmp("boot", argv[1]))
			memcpy(pHeader->signature, BOOT_HEADER, SIGNATURE_LEN);
		else if (!strcmp("linux", argv[1]))
			memcpy(pHeader->signature, FW_HEADER, SIGNATURE_LEN);
		else if (!strcmp("linux-ro", argv[1]))
			memcpy(pHeader->signature, FW_HEADER_WITH_ROOT,
			       SIGNATURE_LEN);
		else if (!strcmp("signature", argv[1])) {
			if (strlen(argv[6]) != SIGNATURE_LEN) {
				fprintf(stderr, "Signature must be exactly %d characters\n",
					SIGNATURE_LEN);
				free(pHeader);
				exit(1);
			}
			memcpy(pHeader->signature, argv[6], SIGNATURE_LEN);
		} else {
			fprintf(stderr, "Unsupported image type: %s\n", argv[1]);
			free(pHeader);
			exit(1);
		}
		pHeader->len = htonl((uint32_t)(size - (int)sizeof(IMG_HEADER_T)));
		pHeader->startAddr = htonl(startAddr);
		pHeader->burnAddr = htonl(burnAddr);

		if (!strcmp("root", argv[1])) {
			uint32_t fs_len;

			if (status.st_size < SIZE_OF_SQFS_SUPER_BLOCK) {
				fprintf(stderr, "Root filesystem image too small, need at least %d bytes\n",
					SIZE_OF_SQFS_SUPER_BLOCK);
				free(pHeader);
				exit(1);
			}
			fs_len = htonl((uint32_t)(size -
						  (int)sizeof(IMG_HEADER_T) -
						  (int)sizeof(checksum) -
						  SIZE_OF_SQFS_SUPER_BLOCK));
			memcpy(buf + 8, &fs_len, 4);
		}

		checksum = htons(calculateChecksum(buf, status.st_size));
		*((uint16_t *)&buf[size - (int)sizeof(IMG_HEADER_T) -
				   (int)sizeof(checksum)]) = checksum;
	} else { // is_vmlinux=1
		*((uint32_t *)pHeader) = htonl(padding_len);
		lchecksum = htonl(
			calculate_long_checksum(buf, size - 8));
		memcpy(&buf[size - 8], &lchecksum, 4);
	}

	// Write image to output file
	fh = open(outFile, O_WRONLY | O_CREAT | O_TRUNC, 0666);
	if (fh == -1) {
		fprintf(stderr, "Create output file error! [%s]\n", outFile);
		free(pHeader);
		exit(1);
	}
	if (write(fh, pHeader, size) != size) {
		fprintf(stderr, "Write output file error! [%s]\n", outFile);
		close(fh);
		free(pHeader);
		exit(1);
	}
	if (close(fh) != 0) {
		fprintf(stderr, "Write output file error! [%s]\n", outFile);
		free(pHeader);
		exit(1);
	}

	if (is_vmlinuxhdr)
		printf("Generate image successfully, length=%d, checksum=0x%x, padding=%d, start address=0x%08x\n",
		       size - 12 - (int)padding_len,
		       (unsigned int)ntohl(lchecksum), (int)padding_len,
		       (unsigned int)start_addr);
	else if (!is_vmlinux)
		printf("Generate image successfully, length=%d, checksum=0x%x\n",
		       (int)ntohl(pHeader->len),
		       (unsigned int)ntohs(checksum));
	else
		printf("Generate image successfully, length=%d, checksum=0x%x, padding=%d\n",
		       size - 8 - (int)padding_len,
		       (unsigned int)ntohl(lchecksum), (int)padding_len);

	free(pHeader);
	return 0;
}
