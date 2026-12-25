#include "EncryptedChunkFormat.hpp"

#include <array>
#include <limits>

using namespace std;

namespace vault {
namespace {

constexpr array<unsigned char, 4> Magic{{'S', 'D', 'F', 'V'}};
constexpr uint8_t Version = 1;
constexpr uint8_t AlgorithmAes256Gcm = 1;
constexpr uint8_t KdfPbkdf2Sha256 = 1;
constexpr uint16_t SaltSize = 16;
constexpr uint16_t NonceSize = 12;
constexpr uint16_t TagSize = 16;
constexpr size_t FixedHeaderSize = 34;

bool readBytes(istream& input, ByteBuffer& buffer) {
    input.read((char*)buffer.data(), (streamsize)buffer.size());
    return input.gcount() == (streamsize)buffer.size();
}

void appendUint16(ByteBuffer& output, uint16_t value) {
    output.push_back((unsigned char)((value >> 8) & 0xff));
    output.push_back((unsigned char)(value & 0xff));
}

void appendUint32(ByteBuffer& output, uint32_t value) {
    output.push_back((unsigned char)((value >> 24) & 0xff));
    output.push_back((unsigned char)((value >> 16) & 0xff));
    output.push_back((unsigned char)((value >> 8) & 0xff));
    output.push_back((unsigned char)(value & 0xff));
}

void appendUint64(ByteBuffer& output, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back((unsigned char)((value >> shift) & 0xff));
    }
}

uint16_t readUint16(const ByteBuffer& input, size_t offset) {
    return (uint16_t)((input[offset] << 8) | input[offset + 1]);
}

uint32_t readUint32(const ByteBuffer& input, size_t offset) {
    return ((uint32_t)input[offset] << 24)
        | ((uint32_t)input[offset + 1] << 16)
        | ((uint32_t)input[offset + 2] << 8)
        | (uint32_t)input[offset + 3];
}

uint64_t readUint64(const ByteBuffer& input, size_t offset) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) {
        value = (value << 8) | input[offset + i];
    }
    return value;
}

bool parseFixedHeader(const ByteBuffer& fixed, EncryptedChunkHeader& header, string& error) {
    if (fixed.size() != FixedHeaderSize) {
        error = "invalid encrypted chunk header size";
        return false;
    }

    for (size_t i = 0; i < Magic.size(); ++i) {
        if (fixed[i] != Magic[i]) {
            error = "invalid encrypted chunk header magic";
            return false;
        }
    }

    header.version = fixed[4];
    header.algorithm = fixed[5];
    header.kdf = fixed[6];
    header.flags = fixed[7];
    header.kdfIterations = readUint32(fixed, 8);
    header.saltSize = readUint16(fixed, 12);
    header.nonceSize = readUint16(fixed, 14);
    header.tagSize = readUint16(fixed, 16);
    header.plainSize = readUint64(fixed, 18);
    header.cipherSize = readUint64(fixed, 26);

    return validateEncryptedChunkHeader(header, error);
}

} // namespace

size_t EncryptedChunkHeader::serializedSize() const {
    return FixedHeaderSize + salt.size() + nonce.size();
}

uint64_t EncryptedChunkHeader::packetSize() const {
    return serializedSize() + cipherSize + tagSize;
}

size_t encryptedChunkFixedHeaderSize() {
    return FixedHeaderSize;
}

ByteBuffer serializeEncryptedChunkHeader(const EncryptedChunkHeader& header) {
    ByteBuffer output;
    output.reserve(header.serializedSize());

    output.insert(output.end(), Magic.begin(), Magic.end());
    output.push_back(header.version);
    output.push_back(header.algorithm);
    output.push_back(header.kdf);
    output.push_back(header.flags);
    appendUint32(output, header.kdfIterations);
    appendUint16(output, header.saltSize);
    appendUint16(output, header.nonceSize);
    appendUint16(output, header.tagSize);
    appendUint64(output, header.plainSize);
    appendUint64(output, header.cipherSize);
    output.insert(output.end(), header.salt.begin(), header.salt.end());
    output.insert(output.end(), header.nonce.begin(), header.nonce.end());

    return output;
}

bool parseEncryptedChunkPacket(
    const ByteBuffer& packet,
    EncryptedChunkHeader& header,
    ByteBuffer& headerBytes,
    ByteBuffer& ciphertext,
    ByteBuffer& tag,
    string& error
) {
    if (packet.size() < FixedHeaderSize) {
        error = "encrypted chunk is too small to contain a header";
        return false;
    }

    ByteBuffer fixed(packet.begin(), packet.begin() + FixedHeaderSize);
    if (!parseFixedHeader(fixed, header, error)) {
        return false;
    }

    const uint64_t headerSize = FixedHeaderSize + header.saltSize + header.nonceSize;
    const uint64_t packetSize = headerSize + header.cipherSize + header.tagSize;
    if (packetSize > numeric_limits<size_t>::max()) {
        error = "encrypted chunk packet is too large for this platform";
        return false;
    }
    if (packet.size() != (size_t)packetSize) {
        error = "encrypted chunk size does not match its header";
        return false;
    }

    const size_t saltOffset = FixedHeaderSize;
    const size_t nonceOffset = saltOffset + header.saltSize;
    const size_t cipherOffset = nonceOffset + header.nonceSize;
    const size_t tagOffset = cipherOffset + (size_t)header.cipherSize;

    header.salt.assign(packet.begin() + saltOffset, packet.begin() + nonceOffset);
    header.nonce.assign(packet.begin() + nonceOffset, packet.begin() + cipherOffset);
    // Authenticate the fixed header plus salt and nonce as AAD
    headerBytes.assign(packet.begin(), packet.begin() + cipherOffset);
    ciphertext.assign(packet.begin() + cipherOffset, packet.begin() + tagOffset);
    tag.assign(packet.begin() + tagOffset, packet.end());

    return true;
}

bool readEncryptedChunkHeader(istream& input, EncryptedChunkHeader& header, string& error) {
    ByteBuffer fixed(FixedHeaderSize);
    if (!readBytes(input, fixed)) {
        error = "unable to read complete encrypted chunk header";
        return false;
    }

    if (!parseFixedHeader(fixed, header, error)) {
        return false;
    }

    header.salt.assign(header.saltSize, 0);
    if (!readBytes(input, header.salt)) {
        error = "unable to read encrypted chunk salt";
        return false;
    }

    header.nonce.assign(header.nonceSize, 0);
    if (!readBytes(input, header.nonce)) {
        error = "unable to read encrypted chunk nonce";
        return false;
    }

    return true;
}

bool validateEncryptedChunkHeader(const EncryptedChunkHeader& header, string& error) {
    if (header.version != Version) {
        error = "unsupported encrypted chunk version";
        return false;
    }
    if (header.algorithm != AlgorithmAes256Gcm) {
        error = "unsupported encrypted chunk algorithm";
        return false;
    }
    if (header.kdf != KdfPbkdf2Sha256) {
        error = "unsupported encrypted chunk KDF";
        return false;
    }
    if (header.flags != 0) {
        error = "unsupported encrypted chunk flags";
        return false;
    }
    if (header.kdfIterations == 0) {
        error = "invalid encrypted chunk KDF iteration count";
        return false;
    }
    if (header.saltSize != SaltSize) {
        error = "invalid encrypted chunk salt size";
        return false;
    }
    if (header.nonceSize != NonceSize) {
        error = "invalid encrypted chunk nonce size";
        return false;
    }
    if (header.tagSize != TagSize) {
        error = "invalid encrypted chunk tag size";
        return false;
    }
    if (header.cipherSize != header.plainSize) {
        error = "AES-GCM chunk ciphertext size must match plaintext size";
        return false;
    }

    return true;
}

} // namespace vault
