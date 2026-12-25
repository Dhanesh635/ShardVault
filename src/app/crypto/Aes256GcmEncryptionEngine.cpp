#include "Aes256GcmEncryptionEngine.hpp"

#include "EncryptedChunkFormat.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <memory>

using namespace std;

namespace vault {
namespace {

constexpr uint32_t KdfIterations = 100000;
constexpr size_t DerivedKeySize = 32;
constexpr size_t SaltSize = 16;
constexpr size_t NonceSize = 12;
constexpr size_t TagSize = 16;

using EvpCipherContext = unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

EvpCipherContext makeCipherContext() {
    return EvpCipherContext(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
}

bool randomBytes(ByteBuffer& output, size_t size, string& error) {
    output.assign(size, 0);
    if (RAND_bytes(output.data(), (int)output.size()) != 1) {
        error = "unable to generate secure random bytes";
        return false;
    }
    return true;
}

bool deriveKey(
    const CryptoKey& password,
    const ByteBuffer& salt,
    uint32_t iterations,
    ByteBuffer& derivedKey,
    string& error
) {
    if (password.empty()) {
        error = "password must not be empty";
        return false;
    }
    if (iterations == 0) {
        error = "KDF iterations must be greater than zero";
        return false;
    }

    derivedKey.assign(DerivedKeySize, 0);
    int ok = PKCS5_PBKDF2_HMAC(
        (const char*)password.bytes.data(),
        (int)password.bytes.size(),
        salt.data(),
        (int)salt.size(),
        (int)iterations,
        EVP_sha256(),
        (int)derivedKey.size(),
        derivedKey.data()
    );
    if (ok != 1) {
        error = "unable to derive encryption key from password";
        return false;
    }

    return true;
}

bool gcmEncrypt(
    const ByteBuffer& plaintext,
    const ByteBuffer& derivedKey,
    const ByteBuffer& nonce,
    const ByteBuffer& aad,
    ByteBuffer& ciphertext,
    ByteBuffer& tag,
    string& error
) {
    auto ctx = makeCipherContext();
    if (!ctx) {
        error = "unable to allocate AES-GCM context";
        return false;
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        error = "unable to initialize AES-GCM encryption";
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, (int)nonce.size(), nullptr) != 1) {
        error = "unable to configure AES-GCM nonce size";
        return false;
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, derivedKey.data(), nonce.data()) != 1) {
        error = "unable to set AES-GCM encryption key";
        return false;
    }

    int outLen = 0;
    if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &outLen, aad.data(), (int)aad.size()) != 1) {
        error = "unable to authenticate AES-GCM header";
        return false;
    }
    outLen = 0; // reset after AAD so empty chunks stay 0 bytes

    ciphertext.assign(plaintext.size(), 0);
    if (!plaintext.empty() && EVP_EncryptUpdate(
        ctx.get(), ciphertext.data(), &outLen, plaintext.data(), (int)plaintext.size()
    ) != 1) {
        error = "unable to encrypt AES-GCM chunk";
        return false;
    }

    int finalLen = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + outLen, &finalLen) != 1) {
        error = "unable to finalize AES-GCM encryption";
        return false;
    }
    ciphertext.resize((size_t)(outLen + finalLen));

    tag.assign(TagSize, 0);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, (int)tag.size(), tag.data()) != 1) {
        error = "unable to read AES-GCM authentication tag";
        return false;
    }

    return true;
}

bool gcmDecrypt(
    const ByteBuffer& ciphertext,
    const ByteBuffer& derivedKey,
    const ByteBuffer& nonce,
    const ByteBuffer& aad,
    const ByteBuffer& tag,
    ByteBuffer& plaintext,
    string& error
) {
    auto ctx = makeCipherContext();
    if (!ctx) {
        error = "unable to allocate AES-GCM context";
        return false;
    }

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        error = "unable to initialize AES-GCM decryption";
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, (int)nonce.size(), nullptr) != 1) {
        error = "unable to configure AES-GCM nonce size";
        return false;
    }
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, derivedKey.data(), nonce.data()) != 1) {
        error = "unable to set AES-GCM decryption key";
        return false;
    }

    int outLen = 0;
    if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &outLen, aad.data(), (int)aad.size()) != 1) {
        error = "unable to authenticate AES-GCM header";
        return false;
    }
    outLen = 0; // reset after AAD so empty chunks stay 0 bytes

    plaintext.assign(ciphertext.size(), 0);
    if (!ciphertext.empty() && EVP_DecryptUpdate(
        ctx.get(), plaintext.data(), &outLen, ciphertext.data(), (int)ciphertext.size()
    ) != 1) {
        error = "unable to decrypt AES-GCM chunk";
        return false;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, (int)tag.size(), (void*)tag.data()) != 1) {
        error = "unable to set AES-GCM authentication tag";
        return false;
    }

    int finalLen = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + outLen, &finalLen) != 1) {
        error = "authentication failed: ciphertext, header, password, or tag is invalid";
        plaintext.clear();
        return false;
    }
    plaintext.resize((size_t)(outLen + finalLen));

    return true;
}

} // namespace

string Aes256GcmEncryptionEngine::algorithmId() const {
    return "aes-256-gcm-pbkdf2-sha256-v1";
}

bool Aes256GcmEncryptionEngine::encrypt(
    const ByteBuffer& plaintext,
    const CryptoKey& key,
    const EncryptionContext&,
    ByteBuffer& ciphertext,
    string& error
) const {
    EncryptedChunkHeader header;
    header.kdfIterations = KdfIterations;
    header.plainSize = plaintext.size();
    header.cipherSize = plaintext.size();

    if (!randomBytes(header.salt, SaltSize, error)) {
        return false;
    }
    if (!randomBytes(header.nonce, NonceSize, error)) {
        return false;
    }
    header.saltSize = (uint16_t)header.salt.size();
    header.nonceSize = (uint16_t)header.nonce.size();
    header.tagSize = TagSize;

    ByteBuffer derivedKey;
    if (!deriveKey(key, header.salt, header.kdfIterations, derivedKey, error)) {
        return false;
    }

    ByteBuffer headerBytes = serializeEncryptedChunkHeader(header);
    ByteBuffer encryptedPayload;
    ByteBuffer tag;
    if (!gcmEncrypt(plaintext, derivedKey, header.nonce, headerBytes, encryptedPayload, tag, error)) {
        return false;
    }

    ciphertext.clear();
    ciphertext.reserve(headerBytes.size() + encryptedPayload.size() + tag.size());
    ciphertext.insert(ciphertext.end(), headerBytes.begin(), headerBytes.end());
    ciphertext.insert(ciphertext.end(), encryptedPayload.begin(), encryptedPayload.end());
    ciphertext.insert(ciphertext.end(), tag.begin(), tag.end());

    return true;
}

bool Aes256GcmEncryptionEngine::decrypt(
    const ByteBuffer& ciphertext,
    const CryptoKey& key,
    const EncryptionContext&,
    ByteBuffer& plaintext,
    string& error
) const {
    EncryptedChunkHeader header;
    ByteBuffer headerBytes;
    ByteBuffer encryptedPayload;
    ByteBuffer tag;
    if (!parseEncryptedChunkPacket(ciphertext, header, headerBytes, encryptedPayload, tag, error)) {
        plaintext.clear();
        return false;
    }

    ByteBuffer derivedKey;
    if (!deriveKey(key, header.salt, header.kdfIterations, derivedKey, error)) {
        plaintext.clear();
        return false;
    }

    return gcmDecrypt(encryptedPayload, derivedKey, header.nonce, headerBytes, tag, plaintext, error);
}

} // namespace vault
