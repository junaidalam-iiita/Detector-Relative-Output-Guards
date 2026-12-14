// agentsec_tpm_signer: ECDSA P-256 signing with a non-exportable key held by the TPM.
//
//   agentsec_tpm_signer create <name> [--software]   create the key, print the public point (hex, 04||X||Y)
//   agentsec_tpm_signer public <name> [--software]   print the public point of an existing key
//   agentsec_tpm_signer sign <name> [--software]     read a message on stdin, print r||s (hex)
//   agentsec_tpm_signer delete <name> [--software]
//
// The key is created by the Microsoft Platform Crypto Provider, which keeps the
// private half inside the TPM, and without NCRYPT_ALLOW_EXPORT_FLAG, so neither an
// administrator nor malware can read it out. --software uses the Microsoft Software
// Key Storage Provider instead; it exists only for testing on machines with no TPM
// and gives no hardware protection. The provider used is printed on stderr.
//
// Limitation (documented in the paper): an administrator on a compromised host can
// still ask the TPM to sign arbitrary messages. The key prevents export and
// off-host forgery; it does not authenticate the content being signed.

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <cstdio>
#include <cstring>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#ifndef MS_PLATFORM_CRYPTO_PROVIDER
#define MS_PLATFORM_CRYPTO_PROVIDER L"Microsoft Platform Crypto Provider"
#endif
#ifndef MS_KEY_STORAGE_PROVIDER
#define MS_KEY_STORAGE_PROVIDER L"Microsoft Software Key Storage Provider"
#endif

namespace {

struct Handle {
    NCRYPT_HANDLE value = 0;
    ~Handle() {
        if (value) NCryptFreeObject(value);
    }
};

std::wstring widen(const char* text) {
    int size = MultiByteToWideChar(CP_UTF8, 0, text, -1, nullptr, 0);
    std::wstring out(static_cast<size_t>(size > 0 ? size - 1 : 0), L'\0');
    if (size > 1) MultiByteToWideChar(CP_UTF8, 0, text, -1, out.data(), size);
    return out;
}

std::string hex(const unsigned char* data, size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0f]);
    }
    return out;
}

int fail(const char* step, SECURITY_STATUS status) {
    std::fprintf(stderr, "agentsec_tpm_signer: %s failed (0x%08lx)\n", step, static_cast<unsigned long>(status));
    return 2;
}

bool sha256(const std::vector<unsigned char>& message, unsigned char digest[32]) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    NTSTATUS status = BCryptHash(algorithm, nullptr, 0, const_cast<PUCHAR>(message.data()),
                                 static_cast<ULONG>(message.size()), digest, 32);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return status == 0;
}

int print_public(NCRYPT_KEY_HANDLE key) {
    DWORD size = 0;
    SECURITY_STATUS status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0, &size, 0);
    if (status != ERROR_SUCCESS) return fail("NCryptExportKey(size)", status);
    std::vector<unsigned char> blob(size);
    status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(), size, &size, 0);
    if (status != ERROR_SUCCESS) return fail("NCryptExportKey", status);
    auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    if (header->dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || header->cbKey != 32) {
        std::fprintf(stderr, "agentsec_tpm_signer: unexpected key blob\n");
        return 2;
    }
    const unsigned char* point = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
    std::printf("04%s\n", hex(point, 64).c_str());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: agentsec_tpm_signer create|public|sign|delete <name> [--software]\n");
        return 1;
    }
    const std::string command = argv[1];
    const std::wstring name = widen(argv[2]);
    const bool software = argc > 3 && std::strcmp(argv[3], "--software") == 0;
    const wchar_t* provider_name = software ? MS_KEY_STORAGE_PROVIDER : MS_PLATFORM_CRYPTO_PROVIDER;

    Handle provider;
    SECURITY_STATUS status = NCryptOpenStorageProvider(&provider.value, provider_name, 0);
    if (status != ERROR_SUCCESS) return fail(software ? "open software provider" : "open TPM provider", status);
    std::fprintf(stderr, "agentsec_tpm_signer: provider %s\n", software ? "software (no hardware protection)" : "TPM");

    Handle key;
    if (command == "create") {
        status = NCryptCreatePersistedKey(provider.value, &key.value, BCRYPT_ECDSA_P256_ALGORITHM, name.c_str(), 0, 0);
        if (status != ERROR_SUCCESS) return fail("NCryptCreatePersistedKey", status);
        DWORD export_policy = 0;  // no NCRYPT_ALLOW_EXPORT_FLAG: the private key cannot leave the provider
        status = NCryptSetProperty(key.value, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&export_policy),
                                   sizeof(export_policy), NCRYPT_PERSIST_FLAG);
        if (status != ERROR_SUCCESS) return fail("set export policy", status);
        status = NCryptFinalizeKey(key.value, 0);
        if (status != ERROR_SUCCESS) return fail("NCryptFinalizeKey", status);
        return print_public(key.value);
    }

    status = NCryptOpenKey(provider.value, &key.value, name.c_str(), 0, 0);
    if (status != ERROR_SUCCESS) return fail("NCryptOpenKey", status);

    if (command == "public") return print_public(key.value);
    if (command == "delete") {
        status = NCryptDeleteKey(key.value, 0);
        key.value = 0;  // NCryptDeleteKey frees the handle
        return status == ERROR_SUCCESS ? 0 : fail("NCryptDeleteKey", status);
    }
    if (command == "sign") {
        std::vector<unsigned char> message((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
        unsigned char digest[32];
        if (!sha256(message, digest)) return fail("SHA-256", 0);
        DWORD size = 0;
        status = NCryptSignHash(key.value, nullptr, digest, sizeof(digest), nullptr, 0, &size, 0);
        if (status != ERROR_SUCCESS) return fail("NCryptSignHash(size)", status);
        std::vector<unsigned char> signature(size);
        status = NCryptSignHash(key.value, nullptr, digest, sizeof(digest), signature.data(), size, &size, 0);
        if (status != ERROR_SUCCESS) return fail("NCryptSignHash", status);
        std::printf("%s\n", hex(signature.data(), size).c_str());  // r || s, 64 bytes for P-256
        return 0;
    }
    std::fprintf(stderr, "agentsec_tpm_signer: unknown command %s\n", command.c_str());
    return 1;
}
