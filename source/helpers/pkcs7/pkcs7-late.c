// Copyright (C) 2004-2024 Artifex Software, Inc.
//
// This file is part of MuPDF.
//
// MuPDF is free software: you can redistribute it and/or modify it under the
// terms of the GNU Affero General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option)
// any later version.
//
// MuPDF is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
// details.
//
// You should have received a copy of the GNU Affero General Public License
// along with MuPDF. If not, see <https://www.gnu.org/licenses/agpl-3.0.en.html>
//
// Alternative licensing terms are available from the licensor.
// For commercial licensing, see <https://www.artifex.com/> or contact
// Artifex Software, Inc., 39 Mesa Street, Suite 108A, San Francisco,
// CA 94129, USA, for further information.


#include "mupdf/fitz.h"
#include "mupdf/pdf.h"

#include "mupdf/helpers/pkcs7-openssl.h"

#include <dlfcn.h>

/* Signatures are libmupdf-pkcs7.so (pkcs7-openssl.c), which links OpenSSL and is
 * opened for the first document that has one, or is to have one: it needn't be
 * installed. An ELF note names it, for what reads which libraries a program uses:
 * https://uapi-group.org/specifications/specs/elf_dlopen_metadata/ */
#define LIBRARY "libmupdf-pkcs7.so"
#define NOTE "[{\"feature\":\"pkcs7\",\"description\":\"Signatures\"," \
	"\"priority\":\"suggested\",\"soname\":[\"" LIBRARY "\"]}]"

__attribute__((used, section(".note.dlopen"), aligned(4)))
static const struct {
	uint32_t namesz, descsz, type;
	char name[4];
	char desc[(sizeof(NOTE) + 3) / 4 * 4];
} note = { 4, sizeof(NOTE), 0x407c0c0a, "FDO", NOTE };

static void *
library_function(fz_context *ctx, const char *name)
{
	void *library = dlopen(LIBRARY, RTLD_NOW);
	void *function = library ? dlsym(library, name) : NULL;

	if (!function)
		fz_throw(ctx, FZ_ERROR_UNSUPPORTED, "no signatures: %s", dlerror());
	return function;
}

pdf_pkcs7_signer *
pkcs7_openssl_read_pfx(fz_context *ctx, const char *pfile, const char *pw)
{
	pdf_pkcs7_signer *(*read_pfx)(fz_context *, const char *, const char *) = library_function(ctx, "pkcs7_openssl_read_pfx");
	return read_pfx(ctx, pfile, pw);
}

pdf_pkcs7_verifier *
pkcs7_openssl_new_verifier(fz_context *ctx)
{
	pdf_pkcs7_verifier *(*new_verifier)(fz_context *) = library_function(ctx, "pkcs7_openssl_new_verifier");
	return new_verifier(ctx);
}
