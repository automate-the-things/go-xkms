/*
 * A PKCS#11 module whose function list is a version and nothing after it.
 *
 * The version lies in the last bytes of a page, and the page after it cannot
 * be read: a program that reads the functions before it looks at the version
 * dies of SIGSEGV.
 *
 * MAJOR and MINOR, given with -D, are the version.
 */

#include <stddef.h>
#include <sys/mman.h>
#include <unistd.h>

#include "pkcs11.h"

__attribute__((visibility("default"))) CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	unsigned char *pages = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CK_VERSION *version;

	if (pages == MAP_FAILED || mprotect(pages + page, page, PROT_NONE) != 0)
		return CKR_HOST_MEMORY;
	/* The list is as aligned as the pointers it should hold. */
	version = (CK_VERSION *)(pages + page - sizeof(void *));
	version->major = MAJOR;
	version->minor = MINOR;
	*ppFunctionList = (CK_FUNCTION_LIST_PTR)version;
	return CKR_OK;
}
