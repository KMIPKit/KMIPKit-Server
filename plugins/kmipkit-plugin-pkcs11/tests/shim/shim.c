/* A PKCS#11 library that is another one, SoftHSM, with failures on purpose:
 * what the tests of the plugin put between it and the token. For tests
 * alone; `.github/workflows/ci.yml` builds it:
 *
 *     cc -shared -fPIC -Wall -Wextra -I <folder of pkcs11.h> -o shim.so shim.c
 *
 * KMIPKIT_SHIM_REAL is the library behind. KMIPKIT_SHIM_CONTROL is a file the
 * tests write, one order in each line, read in every call:
 *
 *     cant-lock              C_Initialize says CKR_CANT_LOCK to who has threads
 *     removed                the token is out: its sessions die, and with them
 *                            the login
 *     flags N                these flags of the token are on, besides its own
 *     sessions N             the token has this many sessions that write
 *     all-sessions N         the token has this many sessions in all
 *     no-exponent            the token does not say the public exponent of an
 *                            RSA key, of its private object or of its public one
 *     own-iv                 the token writes an IV of its own over that of GCM
 *     extractable            the token says that its keys may leave it
 *     logout                 the login ends when a search has found something:
 *                            between the search and the use of what it found
 *     no-mechanism N         the token does not have this mechanism
 *     stays N                an object of this class (CKA_CLASS) is not
 *                            destroyed: the device fails
 *     short-mac              the length of a MAC is not looked at
 *     uses-only-go           a use of a key can be taken away and not written
 *                            again, not even one the key has
 *     before NAME CODE       the function answers this, and does nothing
 *     after NAME CODE        the function does its work, and answers this
 *
 * A number is decimal, or hexadecimal with 0x. What the tests count is added
 * to the file KMIPKIT_SHIM_CONTROL with `.log` at the end: each C_Login with
 * its answer, each C_OpenSession that opened one and each C_CloseSession with
 * the session, and `overlap` if two threads are in the library at once.
 */
#include <dlfcn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pkcs11.h"

static CK_FUNCTION_LIST *real;
static CK_FUNCTION_LIST mine;
static atomic_int inside;
static atomic_int is_out;
/* The sessions that are open, 0 where there is none: they are closed one by
 * one too, and C_CloseAllSessions is not counted on. */
static atomic_ulong open_[1024];

static void swap(unsigned long from, unsigned long to) {
    for (size_t i = 0; i < sizeof open_ / sizeof *open_; i++) {
        unsigned long expected = from;
        if (atomic_compare_exchange_strong(&open_[i], &expected, to)) return;
    }
}

static void note(const char *what, unsigned long number) {
    char path[4096];
    const char *control = getenv("KMIPKIT_SHIM_CONTROL");
    if (!control) return;
    snprintf(path, sizeof path, "%s.log", control);
    FILE *file = fopen(path, "a");
    if (file) {
        fprintf(file, "%s 0x%lx\n", what, number);
        fclose(file);
    }
}

/* Whether there is an order. `name`: of this function. `number`: where its
 * number is put. */
static int ordered(const char *order, const char *name, unsigned long *number) {
    char line[256], first[64], second[64], third[64];
    int found = 0;
    const char *control = getenv("KMIPKIT_SHIM_CONTROL");
    FILE *file = control ? fopen(control, "r") : NULL;
    if (!file) return 0;
    while (!found && fgets(line, sizeof line, file)) {
        int words = sscanf(line, "%63s %63s %63s", first, second, third);
        if (words < 1 || strcmp(first, order)) continue;
        if (name && (words < 3 || strcmp(second, name))) continue;
        if (number) *number = strtoul(name ? third : second, NULL, 0);
        found = 1;
    }
    fclose(file);
    return found;
}

/* A token that is taken out takes its sessions with it. */
static int out(void) {
    int now = ordered("removed", NULL, NULL);
    if (now && !atomic_exchange(&is_out, 1)) {
        CK_SLOT_ID slots[64];
        CK_ULONG count = 64;
        if (real->C_GetSlotList(CK_TRUE, slots, &count) == CKR_OK)
            for (CK_ULONG i = 0; i < count; i++) real->C_CloseAllSessions(slots[i]);
        for (size_t i = 0; i < sizeof open_ / sizeof *open_; i++) {
            unsigned long session = atomic_exchange(&open_[i], 0);
            if (session) real->C_CloseSession(session);
        }
    }
    if (!now) atomic_store(&is_out, 0);
    return now;
}

static int enter(const char *name, CK_RV gone, CK_RV *answer) {
    unsigned long code;
    if (atomic_fetch_add(&inside, 1)) note("overlap", 1);
    if (gone && out()) *answer = gone;
    else if (ordered("before", name, &code)) *answer = code;
    else return 1;
    atomic_fetch_sub(&inside, 1);
    return 0;
}

static CK_RV leave(const char *name, CK_RV answer) {
    unsigned long code;
    if (answer == CKR_OK && ordered("after", name, &code)) answer = code;
    atomic_fetch_sub(&inside, 1);
    return answer;
}

/* GONE: what the function answers when the token is out; 0: it goes on. */
#define PASS(NAME, GONE, PARAMETERS, ARGUMENTS)                                \
    CK_RV NAME PARAMETERS {                                                    \
        CK_RV answer;                                                          \
        if (!enter(#NAME, GONE, &answer)) return answer;                       \
        return leave(#NAME, real->NAME ARGUMENTS);                             \
    }

#define S CK_SESSION_HANDLE s
#define O CK_OBJECT_HANDLE o
#define M CK_MECHANISM_PTR m
#define IN(N) CK_BYTE_PTR N, CK_ULONG N##_len
#define OUT(N) CK_BYTE_PTR N, CK_ULONG_PTR N##_len
#define GONE CKR_DEVICE_REMOVED

PASS(C_GetSessionInfo, GONE, (S, CK_SESSION_INFO_PTR i), (s, i))
PASS(C_CreateObject, GONE, (S, CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_OBJECT_HANDLE_PTR o),
     (s, t, n, o))
PASS(C_FindObjectsInit, GONE, (S, CK_ATTRIBUTE_PTR t, CK_ULONG n), (s, t, n))
PASS(C_Encrypt, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_EncryptUpdate, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_EncryptFinal, GONE, (S, OUT(b)), (s, b, b_len))
PASS(C_DecryptInit, GONE, (S, M, O), (s, m, o))
PASS(C_Decrypt, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_DecryptUpdate, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_DecryptFinal, GONE, (S, OUT(b)), (s, b, b_len))
PASS(C_SignInit, GONE, (S, M, O), (s, m, o))
PASS(C_Sign, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_SignUpdate, GONE, (S, IN(a)), (s, a, a_len))
PASS(C_SignFinal, GONE, (S, OUT(b)), (s, b, b_len))
PASS(C_VerifyInit, GONE, (S, M, O), (s, m, o))
PASS(C_VerifyUpdate, GONE, (S, IN(a)), (s, a, a_len))
PASS(C_GetSlotInfo, 0, (CK_SLOT_ID i, CK_SLOT_INFO_PTR p), (i, p))
PASS(C_GenerateKey, GONE, (S, M, CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_OBJECT_HANDLE_PTR o),
     (s, m, t, n, o))
PASS(C_GenerateKeyPair, GONE,
     (S, M, CK_ATTRIBUTE_PTR p, CK_ULONG pn, CK_ATTRIBUTE_PTR t, CK_ULONG n,
      CK_OBJECT_HANDLE_PTR po, CK_OBJECT_HANDLE_PTR o),
     (s, m, p, pn, t, n, po, o))
PASS(C_GenerateRandom, GONE, (S, IN(a)), (s, a, a_len))

CK_RV C_SetAttributeValue(S, O, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    CK_RV answer;
    if (!enter("C_SetAttributeValue", GONE, &answer)) return answer;
    if (ordered("uses-only-go", NULL, NULL))
        for (CK_ULONG i = 0; i < n; i++)
            if (t[i].ulValueLen == sizeof(CK_BBOOL) && *(CK_BBOOL *)t[i].pValue)
                return leave("C_SetAttributeValue", CKR_ATTRIBUTE_READ_ONLY);
    return leave("C_SetAttributeValue", real->C_SetAttributeValue(s, o, t, n));
}

CK_RV C_VerifyFinal(S, IN(a)) {
    CK_RV answer;
    if (!enter("C_VerifyFinal", GONE, &answer)) return answer;
    answer = real->C_VerifyFinal(s, a, a_len);
    if (a_len < 32 && ordered("short-mac", NULL, NULL)) answer = CKR_OK;
    return leave("C_VerifyFinal", answer);
}

CK_RV C_OpenSession(CK_SLOT_ID i, CK_FLAGS f, CK_VOID_PTR a, CK_NOTIFY n, CK_SESSION_HANDLE_PTR s) {
    CK_RV answer;
    if (!enter("C_OpenSession", CKR_TOKEN_NOT_PRESENT, &answer)) return answer;
    answer = real->C_OpenSession(i, f, a, n, s);
    if (answer == CKR_OK) {
        swap(0, *s);
        note("C_OpenSession", *s);
    }
    return leave("C_OpenSession", answer);
}

CK_RV C_CloseSession(S) {
    CK_RV answer;
    note("C_CloseSession", s);
    if (!enter("C_CloseSession", GONE, &answer)) return answer;
    swap(s, 0);
    return leave("C_CloseSession", real->C_CloseSession(s));
}

CK_RV C_Initialize(CK_VOID_PTR given) {
    CK_C_INITIALIZE_ARGS *args = given;
    if (args && args->flags & CKF_OS_LOCKING_OK && ordered("cant-lock", NULL, NULL))
        return CKR_CANT_LOCK;
    atomic_store(&is_out, 0);
    return real->C_Initialize(given);
}

CK_RV C_GetSlotList(CK_BBOOL present, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    CK_RV answer;
    if (!enter("C_GetSlotList", 0, &answer)) return answer;
    if (present && out()) {
        *count = 0;
        return leave("C_GetSlotList", CKR_OK);
    }
    return leave("C_GetSlotList", real->C_GetSlotList(present, slots, count));
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_GetTokenInfo", CKR_TOKEN_NOT_PRESENT, &answer)) return answer;
    answer = real->C_GetTokenInfo(slot, info);
    if (answer == CKR_OK) {
        if (ordered("flags", NULL, &number)) info->flags |= number;
        if (ordered("sessions", NULL, &number)) info->ulMaxRwSessionCount = number;
        if (ordered("all-sessions", NULL, &number)) info->ulMaxSessionCount = number;
    }
    return leave("C_GetTokenInfo", answer);
}

CK_RV C_GetMechanismInfo(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_GetMechanismInfo", CKR_TOKEN_NOT_PRESENT, &answer)) return answer;
    if (ordered("no-mechanism", NULL, &number) && type == number)
        return leave("C_GetMechanismInfo", CKR_MECHANISM_INVALID);
    return leave("C_GetMechanismInfo", real->C_GetMechanismInfo(slot, type, info));
}

CK_RV C_Login(S, CK_USER_TYPE user, IN(pin)) {
    CK_RV answer;
    if (!enter("C_Login", GONE, &answer)) return answer;
    answer = real->C_Login(s, user, pin, pin_len);
    note("C_Login", answer);
    return leave("C_Login", answer);
}

CK_RV C_GetAttributeValue(S, O, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    CK_RV answer;
    if (!enter("C_GetAttributeValue", GONE, &answer)) return answer;
    answer = real->C_GetAttributeValue(s, o, t, n);
    if (ordered("no-exponent", NULL, NULL))
        for (CK_ULONG i = 0; i < n; i++)
            if (t[i].type == CKA_PUBLIC_EXPONENT) {
                t[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
                if (answer == CKR_OK) answer = CKR_ATTRIBUTE_TYPE_INVALID;
            }
    if (ordered("extractable", NULL, NULL))
        for (CK_ULONG i = 0; i < n; i++)
            if (t[i].type == CKA_EXTRACTABLE && t[i].pValue) *(CK_BBOOL *)t[i].pValue = CK_TRUE;
    return leave("C_GetAttributeValue", answer);
}

CK_RV C_FindObjects(S, CK_OBJECT_HANDLE_PTR o, CK_ULONG n, CK_ULONG_PTR f) {
    CK_RV answer;
    if (!enter("C_FindObjects", GONE, &answer)) return answer;
    answer = real->C_FindObjects(s, o, n, f);
    if (answer == CKR_OK && *f > 0 && ordered("logout", NULL, NULL)) real->C_Logout(s);
    return leave("C_FindObjects", answer);
}

CK_RV C_DestroyObject(S, O) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_DestroyObject", GONE, &answer)) return answer;
    if (ordered("stays", NULL, &number)) {
        CK_OBJECT_CLASS kind = 0;
        CK_ATTRIBUTE asked = {CKA_CLASS, &kind, sizeof kind};
        if (real->C_GetAttributeValue(s, o, &asked, 1) == CKR_OK && kind == number)
            return leave("C_DestroyObject", CKR_DEVICE_ERROR);
    }
    return leave("C_DestroyObject", real->C_DestroyObject(s, o));
}

CK_RV C_EncryptInit(S, M, O) {
    CK_RV answer;
    if (!enter("C_EncryptInit", GONE, &answer)) return answer;
    if (m->mechanism == CKM_AES_GCM && ordered("own-iv", NULL, NULL)) {
        CK_GCM_PARAMS *gcm = m->pParameter;
        memset(gcm->pIv, 0x5A, gcm->ulIvLen);
    }
    return leave("C_EncryptInit", real->C_EncryptInit(s, m, o));
}

/* Of PKCS#11 2.40 and no more: there is no C_GetInterface. */
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
    if (!real) {
        const char *behind = getenv("KMIPKIT_SHIM_REAL");
        void *library = behind ? dlopen(behind, RTLD_NOW | RTLD_LOCAL) : NULL;
        CK_C_GetFunctionList get;
        if (!library) return CKR_GENERAL_ERROR;
        *(void **)&get = dlsym(library, "C_GetFunctionList");
        if (!get || get(&real) != CKR_OK) return CKR_GENERAL_ERROR;
        mine = *real;
#define TAKE(NAME) mine.NAME = NAME
        TAKE(C_Initialize), TAKE(C_GetSlotList), TAKE(C_GetTokenInfo);
        TAKE(C_GetMechanismInfo), TAKE(C_OpenSession), TAKE(C_CloseSession);
        TAKE(C_GetSessionInfo), TAKE(C_Login), TAKE(C_CreateObject), TAKE(C_DestroyObject);
        TAKE(C_GetAttributeValue), TAKE(C_SetAttributeValue), TAKE(C_FindObjectsInit);
        TAKE(C_FindObjects), TAKE(C_EncryptInit), TAKE(C_Encrypt), TAKE(C_EncryptUpdate);
        TAKE(C_EncryptFinal), TAKE(C_DecryptInit), TAKE(C_Decrypt), TAKE(C_SignInit);
        TAKE(C_Sign), TAKE(C_SignUpdate), TAKE(C_SignFinal), TAKE(C_VerifyInit);
        TAKE(C_VerifyFinal), TAKE(C_GenerateKey), TAKE(C_GenerateKeyPair);
        TAKE(C_GenerateRandom), TAKE(C_DecryptUpdate), TAKE(C_DecryptFinal);
        TAKE(C_VerifyUpdate), TAKE(C_GetSlotInfo);
    }
    *list = &mine;
    return CKR_OK;
}
