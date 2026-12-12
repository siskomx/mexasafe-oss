#ifndef MEXASAFE_WORKSPACE_CALLBACK_H
#define MEXASAFE_WORKSPACE_CALLBACK_H

#include <stdint.h>
#include <string.h>

enum { MX_LOOKUP, MX_OPEN, MX_INSPECT, MX_READ, MX_WRITE, MX_RESIZE, MX_RENAME,
    MX_DELETE, MX_FLUSH, MX_CLOSE, MX_LIST, MX_CLEANUP, MX_GET_SECURITY, MX_KEEP_METADATA,
    MX_CHECK_ROOT, MX_SET_BASIC_INFO };

enum { MX_DIRECTORY_PAGE_ENTRIES = 32 };

enum { MX_RENAME_REPLACE = 1, MX_RENAME_RETAIN_DESTINATION = 2 };
enum { MX_DELETE_POSIX = 2, MX_CLEANUP_UNLINK = 1 };

typedef struct {
    UINT32 Id, Directory;
    UINT64 Length, RevisionTime;
    WCHAR Name[256];
} MX_DIRECTORY_ENTRY;

typedef struct {
    UINT64 Handle, Length;
    UINT32 Id, Transferred, Directory;
} MX_RESULT;
/* Mirrors the Rust ResultData layout in winfsp/native.rs. */
C_ASSERT(sizeof(MX_RESULT) == 32);
C_ASSERT(FIELD_OFFSET(MX_RESULT, Id) == 16);

typedef struct {
    UINT32 Operation, Pid;
    HANDLE Token;
    PCWSTR Name;
    UINT64 Handle, Offset;
    UINT32 Access, Share, Options, Length;
    PVOID Buffer;
} MX_REQUEST;

typedef BOOL (*MX_PROGRESS)(PVOID);
typedef NTSTATUS (*MX_CALL)(PVOID, const MX_REQUEST *, MX_RESULT *, MX_PROGRESS, PVOID);

static BOOL same_dacl(PSECURITY_DESCRIPTOR first, PSECURITY_DESCRIPTOR second)
{
    BOOL present_first, present_second, default_first, default_second;
    PACL first_acl, second_acl;
    if (!GetSecurityDescriptorDacl(first, &present_first, &first_acl, &default_first) ||
        !GetSecurityDescriptorDacl(second, &present_second, &second_acl, &default_second) ||
        !present_first || !present_second || !first_acl || !second_acl ||
        !IsValidAcl(first_acl) || !IsValidAcl(second_acl) ||
        first_acl->AclRevision != second_acl->AclRevision ||
        first_acl->AceCount != second_acl->AceCount || default_first != default_second)
        return FALSE;
    for (DWORD i = 0; i < first_acl->AceCount; ++i)
    {
        PACE_HEADER a, b;
        if (!GetAce(first_acl, i, (PVOID *)&a) || !GetAce(second_acl, i, (PVOID *)&b) ||
            a->AceSize != b->AceSize || memcmp(a, b, a->AceSize))
            return FALSE;
    }
    return TRUE;
}

static BOOL mx_preserves_security(PSECURITY_DESCRIPTOR expected_security,
    SECURITY_INFORMATION information, PSECURITY_DESCRIPTOR security)
{
    /* Only idempotent updates to the immutable broker descriptor are valid. */
    const SECURITY_INFORMATION fields = OWNER_SECURITY_INFORMATION |
        GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    if (!(information & fields) || (information & ~(fields | PROTECTED_DACL_SECURITY_INFORMATION)) ||
        ((information & PROTECTED_DACL_SECURITY_INFORMATION) && !(information & DACL_SECURITY_INFORMATION)) ||
        !security || !IsValidSecurityDescriptor(security))
        return FALSE;
    PSID expected, submitted;
    BOOL default_expected, default_submitted;
    if (((information & OWNER_SECURITY_INFORMATION) &&
            (!GetSecurityDescriptorOwner(expected_security, &expected, &default_expected) ||
             !GetSecurityDescriptorOwner(security, &submitted, &default_submitted) ||
             !expected || !submitted || !EqualSid(expected, submitted))) ||
        ((information & GROUP_SECURITY_INFORMATION) &&
            (!GetSecurityDescriptorGroup(expected_security, &expected, &default_expected) ||
             !GetSecurityDescriptorGroup(security, &submitted, &default_submitted) ||
             !expected || !submitted || !EqualSid(expected, submitted))) ||
        ((information & DACL_SECURITY_INFORMATION) && !same_dacl(expected_security, security)))
        return FALSE;
    return TRUE;
}

#endif
