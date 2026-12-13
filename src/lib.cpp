#include <botan/aead.h>
#include <botan/chacha_rng.h>
#include <botan/cipher_mode.h>
#include <botan/data_src.h>
#include <botan/exceptn.h>
#include <botan/hash.h>
#include <botan/hmac_drbg.h>
#include <botan/kdf.h>
#include <botan/mac.h>
#include <botan/ml_dsa.h>
#include <botan/ml_kem.h>
#include <botan/pk_algs.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>
#include <botan/pwdhash.h>
#include <botan/secmem.h>
#include <botan/slh_dsa.h>
#include <botan/stream_cipher.h>
#include <botan/system_rng.h>
#include <botan/x509_key.h>
#include <stdint.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#define PUBLICAPI __attribute__((visibility("default")))

// plugin-local status codes returned by the cfmp_aead_* entry points
enum {
    CFM_BOTAN_OK = 0,
    CFM_BOTAN_ERROR = 1,             // generic exception, details on stderr
    CFM_BOTAN_UNSUPPORTED_ALGORITHM = 2,
    CFM_BOTAN_INVALID_INPUT = 3,     // bad key/nonce/tag size or call order
    CFM_BOTAN_INTEGRITY_FAILURE = 4, // authentication tag mismatch
    CFM_BOTAN_BUFFER_TOO_SMALL = 5,
};

static uint32_t
ffi_exception(FILE *fp, const char *func, const char *msg, uint32_t ret = CFM_BOTAN_ERROR)
{
    fprintf(fp, "[%s()] Error 0x%08X: %s\n", func, ret, msg);
    return ret;
}

#define FFI_GUARD_FP(fp)                                           \
    catch (std::exception & e)                                     \
    {                                                              \
        return ffi_exception((fp), __func__, e.what());            \
    }                                                              \
    catch (...)                                                    \
    {                                                              \
        return ffi_exception((fp), __func__, "unknown exception"); \
    }

#define FFI_GUARD FFI_GUARD_FP((stderr))

struct Confium;
struct Options;
struct Hash;
struct Aead;
struct Rng;
struct Kdf;
struct Cipher;
struct KemEncapsulator;
struct KemDecapsulator;
struct Signer;
struct Verifier;
struct Key;

extern "C" {
PUBLICAPI uint32_t cfmp_interface_version(Confium *cfm);
PUBLICAPI uint32_t cfmp_initialize(Confium *cfm, const Options *opts);
PUBLICAPI uint32_t cfmp_finalize(Confium *cfm);

PUBLICAPI const uint8_t *cfmp_query_interfaces(Confium *cfm);

PUBLICAPI uint32_t cfmp_hash_create(Confium *   cfm,
                                    Hash **     hash,
                                    const char *name,
                                    Options *   opts);
PUBLICAPI uint32_t cfmp_hash_output_size(Hash *hash, uint32_t *size);
PUBLICAPI uint32_t cfmp_hash_block_size(Hash *hash, uint32_t *size);
PUBLICAPI uint32_t cfmp_hash_update(Hash *hash, const uint8_t *data, uint32_t length);
PUBLICAPI uint32_t cfmp_hash_reset(Hash *hash);
PUBLICAPI uint32_t cfmp_hash_clone(Hash *src, Hash **dst);
PUBLICAPI uint32_t cfmp_hash_finalize(Hash *hash, uint8_t *result, uint32_t length);
PUBLICAPI void     cfmp_hash_destroy(Hash *hash);

PUBLICAPI uint32_t cfmp_aead_create(const Confium * cfm,
                                    Aead **         aead,
                                    const char *    algorithm,
                                    const void *    key,
                                    uint32_t        key_len,
                                    const Options * opts);
PUBLICAPI uint32_t cfmp_aead_set_nonce(Aead *aead, const uint8_t *nonce, uint32_t length);
PUBLICAPI uint32_t cfmp_aead_associated_data_update(Aead *aead, const uint8_t *data, uint32_t length);
PUBLICAPI uint32_t cfmp_aead_encrypt_update(Aead *       aead,
                                            const uint8_t *input,
                                            uint32_t     input_len,
                                            uint8_t *    output,
                                            uint32_t *   output_len);
PUBLICAPI uint32_t cfmp_aead_decrypt_update(Aead *       aead,
                                            const uint8_t *input,
                                            uint32_t     input_len,
                                            uint8_t *    output,
                                            uint32_t *   output_len);
PUBLICAPI uint32_t cfmp_aead_finalize(Aead *aead, uint8_t *tag, uint32_t tag_max, uint32_t *tag_len);
PUBLICAPI uint32_t cfmp_aead_verify_tag(Aead *aead, const uint8_t *tag, uint32_t length);
PUBLICAPI void     cfmp_aead_destroy(Aead *aead);

PUBLICAPI uint32_t cfmp_rng_create(const Confium *cfm,
                                   Rng **        rng,
                                   const char *  algorithm,
                                   const Options *opts);
PUBLICAPI uint32_t cfmp_rng_reseed(Rng *       rng,
                                   const uint8_t *data,
                                   uint32_t    length);
PUBLICAPI uint32_t cfmp_rng_add_entropy(Rng *       rng,
                                        const uint8_t *data,
                                        uint32_t    length);
PUBLICAPI uint32_t cfmp_rng_generate(Rng *   rng,
                                     uint8_t *output,
                                     uint32_t length);
PUBLICAPI void     cfmp_rng_destroy(Rng *rng);

PUBLICAPI uint32_t cfmp_kdf_create(const Confium *cfm,
                                   Kdf **         kdf,
                                   const char *   algorithm,
                                   const Options *opts);
PUBLICAPI uint32_t cfmp_kdf_set_salt(Kdf *kdf, const uint8_t *salt, uint32_t length);
PUBLICAPI uint32_t cfmp_kdf_set_iterations(Kdf *kdf, uint32_t iterations);
PUBLICAPI uint32_t cfmp_kdf_set_memory_cost(Kdf *kdf, uint64_t bytes);
PUBLICAPI uint32_t cfmp_kdf_set_parallelism(Kdf *kdf, uint32_t lanes);
PUBLICAPI uint32_t cfmp_kdf_set_hash(Kdf *kdf, const char *name);
PUBLICAPI uint32_t cfmp_kdf_derive(Kdf *       kdf,
                                   const uint8_t *secret,
                                   uint32_t    secret_len,
                                   uint8_t *   output,
                                   uint32_t    output_len);
PUBLICAPI void     cfmp_kdf_destroy(Kdf *kdf);

PUBLICAPI uint32_t cfmp_cipher_create(const Confium *cfm,
                                      Cipher **      cipher,
                                      const char *   algorithm,
                                      const void *   key,
                                      uint32_t       key_len,
                                      const void *   iv,
                                      uint32_t       iv_len,
                                      const Options *opts);
PUBLICAPI uint32_t cfmp_cipher_block_size(const Cipher *cipher, uint32_t *out);
PUBLICAPI uint32_t cfmp_cipher_key_size(const Cipher *cipher, uint32_t *out);
PUBLICAPI uint32_t cfmp_cipher_iv_size(const Cipher *cipher, uint32_t *out);
PUBLICAPI uint32_t cfmp_cipher_update(Cipher *       cipher,
                                      const uint8_t *input,
                                      uint32_t       input_len,
                                      uint8_t *      output,
                                      uint32_t *     output_len);
PUBLICAPI uint32_t cfmp_cipher_finalize(Cipher *  cipher,
                                        uint8_t * output,
                                        uint32_t  output_max,
                                        uint32_t *output_len);
PUBLICAPI uint32_t cfmp_cipher_reset(Cipher *cipher);
PUBLICAPI void     cfmp_cipher_destroy(Cipher *cipher);

PUBLICAPI uint32_t cfmp_kem_encapsulator_create(const Confium *   cfm,
                                                KemEncapsulator **enc,
                                                const char *      algorithm,
                                                const void *      recipient_pubkey,
                                                uint32_t          pk_len,
                                                const Options *   opts);
PUBLICAPI uint32_t cfmp_kem_encapsulate(KemEncapsulator *enc,
                                        uint8_t *        ct_out,
                                        uint32_t         ct_max,
                                        uint32_t *       ct_len,
                                        uint8_t *        ss_out,
                                        uint32_t         ss_max,
                                        uint32_t *       ss_len);
PUBLICAPI void     cfmp_kem_encapsulator_destroy(KemEncapsulator *enc);
PUBLICAPI uint32_t cfmp_kem_decapsulator_create(const Confium *   cfm,
                                                KemDecapsulator **dec,
                                                const char *      algorithm,
                                                const void *      recipient_seckey,
                                                uint32_t          sk_len,
                                                const Options *   opts);
PUBLICAPI uint32_t cfmp_kem_decapsulate(KemDecapsulator *dec,
                                        const uint8_t *  ciphertext,
                                        uint32_t         ct_len,
                                        uint8_t *        ss_out,
                                        uint32_t         ss_max,
                                        uint32_t *       ss_len);
PUBLICAPI void     cfmp_kem_decapsulator_destroy(KemDecapsulator *dec);
PUBLICAPI uint32_t cfmp_kem_shared_secret_size(const Confium *cfm,
                                               const char *   algorithm,
                                               uint32_t *     out_size);
PUBLICAPI uint32_t cfmp_kem_keypair_generate(const Confium *cfm,
                                             const char *   algorithm,
                                             const uint8_t *seed_optional,
                                             uint32_t       seed_len,
                                             uint8_t *      pk_out,
                                             uint32_t       pk_max,
                                             uint32_t *     pk_len,
                                             uint8_t *      sk_out,
                                             uint32_t       sk_max,
                                             uint32_t *     sk_len);

PUBLICAPI uint32_t cfmp_sig_signer_create(const Confium *cfm,
                                          Signer **      signer,
                                          const char *   algorithm,
                                          const void *   secret_key,
                                          uint32_t       sk_len,
                                          const Options *opts);
PUBLICAPI uint32_t cfmp_sig_signer_set_hash(Signer *signer, const char *hash_name);
PUBLICAPI uint32_t cfmp_sig_signer_update(Signer *signer, const uint8_t *data, uint32_t len);
PUBLICAPI uint32_t cfmp_sig_signer_finalize(Signer *  signer,
                                            uint8_t * sig,
                                            uint32_t  sig_max,
                                            uint32_t *sig_len);
PUBLICAPI void     cfmp_sig_signer_destroy(Signer *signer);
PUBLICAPI uint32_t cfmp_sig_verifier_create(const Confium *cfm,
                                            Verifier **    verifier,
                                            const char *   algorithm,
                                            const void *   public_key,
                                            uint32_t       pk_len,
                                            const Options *opts);
PUBLICAPI uint32_t cfmp_sig_verifier_set_hash(Verifier *verifier, const char *hash_name);
PUBLICAPI uint32_t cfmp_sig_verifier_update(Verifier *verifier, const uint8_t *data, uint32_t len);
PUBLICAPI uint32_t cfmp_sig_verifier_finalize(Verifier *verifier, const uint8_t *sig, uint32_t sig_len);
PUBLICAPI void     cfmp_sig_verifier_destroy(Verifier *verifier);
PUBLICAPI uint32_t cfmp_sig_keypair_generate(const Confium *cfm,
                                             const char *   algorithm,
                                             const uint8_t *seed_optional,
                                             uint32_t       seed_len,
                                             uint8_t *      pk_out,
                                             uint32_t       pk_max,
                                             uint32_t *     pk_len,
                                             uint8_t *      sk_out,
                                             uint32_t       sk_max,
                                             uint32_t *     sk_len);

PUBLICAPI uint32_t cfmp_keyfmt_parse(const Confium *cfm,
                                     Key **         key,
                                     const char *   format,
                                     const char *   algorithm_hint,
                                     const uint8_t *bytes,
                                     uint32_t       len,
                                     const Options *opts);
PUBLICAPI uint32_t cfmp_keyfmt_serialize(const Key * key,
                                         const char *format,
                                         uint8_t *   out,
                                         uint32_t    out_max,
                                         uint32_t *  out_len);
PUBLICAPI uint32_t cfmp_keyfmt_kind(const Key *key, uint32_t *out);
PUBLICAPI uint32_t cfmp_keyfmt_algorithm(const Key *key, char **algorithm_out);
PUBLICAPI uint32_t cfmp_keyfmt_public(const Key *key, Key **public_only_out);
PUBLICAPI void     cfmp_keyfmt_destroy(Key *key);
}

uint32_t
cfmp_interface_version(Confium *cfm)
{
    return 0;
}

uint32_t
cfmp_initialize(Confium *cfm, const Options *opts)
{
    return 0;
}

uint32_t
cfmp_finalize(Confium *cfm)
{
    return 0;
}

const uint8_t *
cfmp_query_interfaces(Confium *cfm)
{
    // packed `name + NUL + version_byte` entries; an empty name
    // terminates the stream. There is NO NUL after the version byte —
    // the next entry's name begins immediately.
    static const uint8_t interfaces[] = {
      'h', 'a', 's', 'h', '\0', 0x00,
      'a', 'e', 'a', 'd', '\0', 0x00,
      'r', 'n', 'g', '\0', 0x00,
      'k', 'd', 'f', '\0', 0x00,
      's', 'y', 'm', 'm', 'e', 't', 'r', 'i', 'c', '\0', 0x00,
      'k', 'e', 'm', '\0', 0x00,
      's', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', '\0', 0x00,
      'k', 'e', 'y', 'f', 'm', 't', '\0', 0x00,
      '\0',
    };
    return interfaces;
}

/*
 * hash interface
 */

uint32_t
cfmp_hash_create(Confium *cfm, Hash **hash, const char *name, Options *opts)
try {
    auto obj = Botan::HashFunction::create(name).release();
    *hash = (Hash *) obj;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_hash_output_size(Hash *hash, uint32_t *size)
try {
    auto obj = (Botan::HashFunction *) hash;
    *size = obj->output_length();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_hash_block_size(Hash *hash, uint32_t *size)
try {
    auto obj = (Botan::HashFunction *) hash;
    *size = obj->hash_block_size();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_hash_update(Hash *hash, const uint8_t *data, uint32_t length)
try {
    auto obj = (Botan::HashFunction *) hash;
    obj->update(data, length);
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_hash_reset(Hash *hash)
try {
    auto obj = (Botan::HashFunction *) hash;
    obj->clear();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_hash_clone(Hash *src, Hash **dst)
try {
    auto obj = (Botan::HashFunction *) src;
    *dst = (Hash *) obj->copy_state().release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_hash_finalize(Hash *hash, uint8_t *result, uint32_t length)
try {
    auto obj = (Botan::HashFunction *) hash;
    if (length < obj->output_length()) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    Botan::secure_vector<uint8_t> digest;
    obj->final(digest);
    std::copy(digest.begin(), digest.end(), result);
    return CFM_BOTAN_OK;
}
FFI_GUARD

void
cfmp_hash_destroy(Hash *hash)
{
    auto obj = (Botan::HashFunction *) hash;
    delete obj;
}

/*
 * aead interface
 *
 * The Confium name of each supported algorithm maps to a Botan
 * specification string. `siv` marks nonce-misuse-resistant modes whose
 * decryption cannot produce plaintext until the authentication tag is
 * known: on the decrypt side every update is buffered, and the
 * plaintext produced by verify_tag is drained through a subsequent
 * decrypt_update call with a zero-length input.
 */

struct AeadAlgoInfo {
    const char *confium_name;
    const char *botan_spec;
    bool        siv;
};

static const AeadAlgoInfo
aead_algorithms[] = {
  { "AES-128-GCM-SIV", "AES-128/GCM-SIV", true },
  { "AES-256-GCM-SIV", "AES-256/GCM-SIV", true },
  { "AES-256-GCM", "AES-256/GCM", false },
  { "ChaCha20-Poly1305", "ChaCha20Poly1305", false },
};

static const AeadAlgoInfo *
aead_algorithm_of(const char *name)
{
    if (name == nullptr) {
        return nullptr;
    }
    for (const auto &entry : aead_algorithms) {
        if (std::strcmp(entry.confium_name, name) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

struct Aead {
    const AeadAlgoInfo *           algo = nullptr;
    Botan::secure_vector<uint8_t>  key;
    Botan::secure_vector<uint8_t>  nonce;
    Botan::secure_vector<uint8_t>  aad;
    std::unique_ptr<Botan::AEAD_Mode> mode;
    bool                           started = false;
    Botan::secure_vector<uint8_t>  buf;     // non-SIV decrypt-side staging
    // SIV modes cannot emit anything until the whole message (and, for
    // decryption, the tag) is known: stream_buf accumulates plaintext
    // (encrypt) or ciphertext (decrypt); pending holds ciphertext
    // (encrypt) or plaintext (decrypt) awaiting a zero-length update.
    Botan::secure_vector<uint8_t>  stream_buf;
    Botan::secure_vector<uint8_t>  pending;
};

static uint32_t
aead_start(Aead *a, Botan::Cipher_Dir dir)
try {
    if (a->mode != nullptr) {
        return CFM_BOTAN_OK;
    }
    if (a->nonce.empty()) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    a->mode = Botan::AEAD_Mode::create(a->algo->botan_spec, dir);
    if (a->mode == nullptr) {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    if (!a->mode->valid_keylength(a->key.size())) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (!a->mode->valid_nonce_length(a->nonce.size())) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    a->mode->set_key(a->key);
    if (!a->aad.empty()) {
        a->mode->set_associated_data(a->aad);
    }
    a->mode->start(a->nonce);
    a->started = true;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_create(const Confium *cfm,
                 Aead **        aead,
                 const char *   algorithm,
                 const void *   key,
                 uint32_t       key_len,
                 const Options *opts)
try {
    if (aead == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *aead = nullptr;
    auto algo = aead_algorithm_of(algorithm);
    if (algo == nullptr) {
        // report "not offered" so the runtime can try other providers
        return CFM_BOTAN_OK;
    }
    if (key == nullptr && key_len != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = new Aead();
    obj->algo = algo;
    auto key_bytes = (const uint8_t *) key;
    obj->key.assign(key_bytes, key_bytes + key_len);
    *aead = (Aead *) obj;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_set_nonce(Aead *aead, const uint8_t *nonce, uint32_t length)
try {
    auto obj = (Aead *) aead;
    if (obj->mode != nullptr) {
        // one message per instance
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (nonce == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->nonce.assign(nonce, nonce + length);
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_associated_data_update(Aead *aead, const uint8_t *data, uint32_t length)
try {
    auto obj = (Aead *) aead;
    if (obj->mode != nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (data == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (length == 0) {
        return CFM_BOTAN_OK;
    }
    obj->aad.insert(obj->aad.end(), data, data + length);
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_encrypt_update(Aead *        aead,
                         const uint8_t *input,
                         uint32_t      input_len,
                         uint8_t *     output,
                         uint32_t *    output_len)
try {
    auto obj = (Aead *) aead;
    if (output_len == nullptr || (input == nullptr && input_len != 0) ||
        (output == nullptr && input_len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (uint32_t code = aead_start(obj, Botan::Cipher_Dir::Encryption)) {
        return code;
    }
    if (obj->algo->siv) {
        // SIV cannot produce ciphertext until the whole message is known
        if (input_len == 0) {
            uint32_t n = std::min<uint32_t>(obj->pending.size(), *output_len);
            if (n > 0) {
                std::copy(obj->pending.begin(), obj->pending.begin() + n, output);
                obj->pending.erase(obj->pending.begin(), obj->pending.begin() + n);
            }
            *output_len = n;
            return CFM_BOTAN_OK;
        }
        obj->stream_buf.insert(obj->stream_buf.end(), input, input + input_len);
        *output_len = 0;
        return CFM_BOTAN_OK;
    }
    Botan::secure_vector<uint8_t> buf(input, input + input_len);
    obj->mode->update(buf);
    if (buf.size() > *output_len) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(buf.begin(), buf.end(), output);
    *output_len = buf.size();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_decrypt_update(Aead *        aead,
                         const uint8_t *input,
                         uint32_t      input_len,
                         uint8_t *     output,
                         uint32_t *    output_len)
try {
    auto obj = (Aead *) aead;
    if (output_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (input_len == 0) {
        // zero-length input drains plaintext produced by verify_tag
        uint32_t n = std::min<uint32_t>(obj->pending.size(), *output_len);
        if (n > 0) {
            std::copy(obj->pending.begin(), obj->pending.begin() + n, output);
            obj->pending.erase(obj->pending.begin(), obj->pending.begin() + n);
        }
        *output_len = n;
        return CFM_BOTAN_OK;
    }
    if (input == nullptr || (output == nullptr)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (uint32_t code = aead_start(obj, Botan::Cipher_Dir::Decryption)) {
        return code;
    }
    if (obj->algo->siv) {
        // SIV cannot decrypt until the tag (via verify_tag) is known
        obj->stream_buf.insert(obj->stream_buf.end(), input, input + input_len);
        *output_len = 0;
        return CFM_BOTAN_OK;
    }
    obj->buf.insert(obj->buf.end(), input, input + input_len);
    obj->mode->update(obj->buf);
    uint32_t n = std::min<uint32_t>(obj->buf.size(), *output_len);
    std::copy(obj->buf.begin(), obj->buf.begin() + n, output);
    *output_len = n;
    obj->buf.clear();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_finalize(Aead *aead, uint8_t *tag, uint32_t tag_max, uint32_t *tag_len)
try {
    auto obj = (Aead *) aead;
    if (tag_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (obj->mode == nullptr || !obj->started) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (obj->algo->siv) {
        // RFC 8452 output layout: tag (16) followed by the ciphertext
        obj->mode->finish(obj->stream_buf);
        if (obj->stream_buf.size() < 16) {
            return CFM_BOTAN_ERROR;
        }
        if (16 > tag_max) {
            return CFM_BOTAN_BUFFER_TOO_SMALL;
        }
        std::copy_n(obj->stream_buf.begin(), 16, tag);
        *tag_len = 16;
        obj->pending.assign(obj->stream_buf.begin() + 16, obj->stream_buf.end());
        obj->stream_buf.clear();
        return CFM_BOTAN_OK;
    }
    Botan::secure_vector<uint8_t> out;
    obj->mode->finish(out);
    if (out.size() > tag_max) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(out.begin(), out.end(), tag);
    *tag_len = out.size();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_aead_verify_tag(Aead *aead, const uint8_t *tag, uint32_t length)
try {
    auto obj = (Aead *) aead;
    if (tag == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (uint32_t code = aead_start(obj, Botan::Cipher_Dir::Decryption)) {
        return code;
    }
    if (obj->algo->siv) {
        // RFC 8452 message layout: tag (16) followed by the ciphertext
        obj->buf = obj->stream_buf;
        obj->buf.insert(obj->buf.begin(), tag, tag + length);
        obj->mode->finish(obj->buf);
        obj->pending.swap(obj->buf);
        obj->stream_buf.clear();
        return CFM_BOTAN_OK;
    }
    obj->buf.insert(obj->buf.end(), tag, tag + length);
    obj->mode->finish(obj->buf);
    obj->pending.insert(obj->pending.end(), obj->buf.begin(), obj->buf.end());
    obj->buf.clear();
    return CFM_BOTAN_OK;
}
catch (Botan::Integrity_Failure & e) {
    return ffi_exception(stderr, __func__, e.what(), CFM_BOTAN_INTEGRITY_FAILURE);
}
FFI_GUARD

void
cfmp_aead_destroy(Aead *aead)
{
    auto obj = (Aead *) aead;
    delete obj;
}

/*
 * rng interface
 *
 * Confium `System` maps to Botan's OS-backed System_RNG; `ChaCha20DRBG`
 * (NIST SP 800-90A style) maps to ChaCha_RNG seeded from System_RNG,
 * with automatic reseeding from the same source; `HMAC-DRBG-SHA256` /
 * `HMAC-DRBG-SHA512` map to HMAC_DRBG seeded and auto-reseeded from
 * System_RNG.
 */

enum class RngKind {
    System,
    ChaCha20DRBG,
    HmacDrbgSha256,
    HmacDrbgSha512,
};

struct Rng {
    RngKind                        kind = RngKind::System;
    Botan::System_RNG              underlying;
    std::unique_ptr<Botan::RandomNumberGenerator> rng;
};

uint32_t
cfmp_rng_create(const Confium *cfm,
                Rng **         rng,
                const char *   algorithm,
                const Options *opts)
try {
    if (rng == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *rng = nullptr;
    RngKind kind;
    if (algorithm != nullptr && std::strcmp(algorithm, "System") == 0) {
        kind = RngKind::System;
    } else if (algorithm != nullptr && std::strcmp(algorithm, "ChaCha20DRBG") == 0) {
        kind = RngKind::ChaCha20DRBG;
    } else if (algorithm != nullptr && std::strcmp(algorithm, "HMAC-DRBG-SHA256") == 0) {
        kind = RngKind::HmacDrbgSha256;
    } else if (algorithm != nullptr && std::strcmp(algorithm, "HMAC-DRBG-SHA512") == 0) {
        kind = RngKind::HmacDrbgSha512;
    } else {
        // report "not offered" so the runtime can try other providers
        return CFM_BOTAN_OK;
    }
    auto obj = new Rng();
    obj->kind = kind;
    switch (kind) {
    case RngKind::System:
        obj->rng = std::make_unique<Botan::System_RNG>();
        break;
    case RngKind::ChaCha20DRBG:
        // seed from the OS at construction; keep drawing automatic
        // reseeds from the same source
        obj->rng = std::make_unique<Botan::ChaCha_RNG>(
            obj->underlying, Botan::RandomNumberGenerator::DefaultReseedInterval);
        break;
    case RngKind::HmacDrbgSha256:
        obj->rng = std::make_unique<Botan::HMAC_DRBG>(
            Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-256)"),
            obj->underlying);
        break;
    case RngKind::HmacDrbgSha512:
        obj->rng = std::make_unique<Botan::HMAC_DRBG>(
            Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-512)"),
            obj->underlying);
        break;
    }
    *rng = (Rng *) obj;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_rng_reseed(Rng *rng, const uint8_t *data, uint32_t length)
try {
    auto obj = (Rng *) rng;
    if (data == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->rng->add_entropy(std::span(data, length));
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_rng_add_entropy(Rng *rng, const uint8_t *data, uint32_t length)
try {
    auto obj = (Rng *) rng;
    if (data == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->rng->add_entropy(std::span(data, length));
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_rng_generate(Rng *rng, uint8_t *output, uint32_t length)
try {
    auto obj = (Rng *) rng;
    if (output == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->rng->randomize(std::span(output, length));
    return CFM_BOTAN_OK;
}
FFI_GUARD

void
cfmp_rng_destroy(Rng *rng)
{
    auto obj = (Rng *) rng;
    delete obj;
}

/*
 * kdf interface
 *
 * Algorithm families and the setters each one honours:
 *
 * | family | salt | iterations | memory_cost | parallelism |
 * |--------|------|-----------|-------------|-------------|
 * | HKDF-*          | yes | no  | no  | no  |
 * | PBKDF2-HMAC-*   | yes | yes | no  | no  |
 * | Argon2id/i/d    | yes | yes (t) | yes (KiB) | yes (lanes) |
 * | Scrypt          | yes | no  | yes (N) | yes (p) |
 *
 * `set_hash` is honoured by no family: the digest is part of the
 * algorithm name (`HKDF-SHA256`, `PBKDF2-HMAC-SHA512`, ...), so a
 * caller receives an error rather than a silently ignored setter.
 * The OpenPGP S2K family is not offered (Botan 3 has no S2K module).
 */

enum class KdfFamily {
    Hkdf,
    Pbkdf2,
    Argon2,
    Scrypt,
};

struct KdfAlgoInfo {
    const char *confium_name;
    KdfFamily   family;
    const char *botan_spec;
};

static const KdfAlgoInfo
kdf_algorithms[] = {
  { "HKDF-SHA256", KdfFamily::Hkdf, "HKDF(SHA-256)" },
  { "HKDF-SHA512", KdfFamily::Hkdf, "HKDF(SHA-512)" },
  { "HKDF-SHA3-256", KdfFamily::Hkdf, "HKDF(SHA-3(256))" },
  { "HKDF-SHA3-512", KdfFamily::Hkdf, "HKDF(SHA-3(512))" },
  { "PBKDF2-HMAC-SHA256", KdfFamily::Pbkdf2, "PBKDF2(SHA-256)" },
  { "PBKDF2-HMAC-SHA512", KdfFamily::Pbkdf2, "PBKDF2(SHA-512)" },
  { "Argon2id", KdfFamily::Argon2, "Argon2id" },
  { "Argon2i", KdfFamily::Argon2, "Argon2i" },
  { "Argon2d", KdfFamily::Argon2, "Argon2d" },
  { "Scrypt", KdfFamily::Scrypt, "Scrypt" },
};

static const KdfAlgoInfo *
kdf_algorithm_of(const char *name)
{
    if (name == nullptr) {
        return nullptr;
    }
    for (const auto &entry : kdf_algorithms) {
        if (std::strcmp(entry.confium_name, name) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

struct Kdf {
    const KdfAlgoInfo *algo = nullptr;
    // HKDF only
    std::unique_ptr<Botan::KDF> kdf;
    // password-hash families only
    std::unique_ptr<Botan::PasswordHashFamily> family;
    Botan::secure_vector<uint8_t>              salt;
    size_t                                     iterations = 0;
    size_t                                     memory_cost = 0;
    size_t                                     parallelism = 0;
};

uint32_t
cfmp_kdf_create(const Confium *cfm,
                Kdf **         kdf,
                const char *   algorithm,
                const Options *opts)
try {
    if (kdf == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *kdf = nullptr;
    auto algo = kdf_algorithm_of(algorithm);
    if (algo == nullptr) {
        // report "not offered" so the runtime can try other providers
        return CFM_BOTAN_OK;
    }
    auto obj = new Kdf();
    obj->algo = algo;
    if (algo->family == KdfFamily::Hkdf) {
        obj->kdf = Botan::KDF::create_or_throw(algo->botan_spec);
    } else {
        obj->family = Botan::PasswordHashFamily::create_or_throw(algo->botan_spec);
    }
    *kdf = (Kdf *) obj;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kdf_set_salt(Kdf *kdf, const uint8_t *salt, uint32_t length)
try {
    auto obj = (Kdf *) kdf;
    if (salt == nullptr && length != 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->salt.assign(salt, salt + length);
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kdf_set_iterations(Kdf *kdf, uint32_t iterations)
try {
    auto obj = (Kdf *) kdf;
    if (obj->algo->family != KdfFamily::Pbkdf2 && obj->algo->family != KdfFamily::Argon2) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->iterations = iterations;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kdf_set_memory_cost(Kdf *kdf, uint64_t bytes)
try {
    auto obj = (Kdf *) kdf;
    if (obj->algo->family != KdfFamily::Argon2 && obj->algo->family != KdfFamily::Scrypt) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->memory_cost = bytes;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kdf_set_parallelism(Kdf *kdf, uint32_t lanes)
try {
    auto obj = (Kdf *) kdf;
    if (obj->algo->family != KdfFamily::Argon2 && obj->algo->family != KdfFamily::Scrypt) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    obj->parallelism = lanes;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kdf_set_hash(Kdf *kdf, const char *name)
try {
    (void) kdf;
    (void) name;
    // every supported family embeds its digest in the algorithm name
    return CFM_BOTAN_INVALID_INPUT;
}
FFI_GUARD

uint32_t
cfmp_kdf_derive(Kdf *         kdf,
                const uint8_t *secret,
                uint32_t      secret_len,
                uint8_t *     output,
                uint32_t      output_len)
try {
    auto obj = (Kdf *) kdf;
    if ((secret == nullptr && secret_len != 0) ||
        (output == nullptr && output_len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    const auto secret_span = std::span(secret, secret_len);
    const auto out = std::span<uint8_t>(output, output_len);
    const auto password = std::string_view((const char *) secret, secret_len);
    switch (obj->algo->family) {
    case KdfFamily::Hkdf:
        if (obj->kdf == nullptr) {
            return CFM_BOTAN_ERROR;
        }
        obj->kdf->derive_key(out, secret_span, obj->salt, {});
        return CFM_BOTAN_OK;
    case KdfFamily::Pbkdf2:
        if (obj->iterations == 0 || obj->salt.empty()) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        obj->family->from_params(obj->iterations)->hash(out, password, obj->salt);
        return CFM_BOTAN_OK;
    case KdfFamily::Argon2:
        if (obj->iterations == 0 || obj->memory_cost == 0 || obj->salt.empty()) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        obj->family
            ->from_params(obj->memory_cost, obj->iterations, std::max<size_t>(obj->parallelism, 1))
            ->hash(out, password, obj->salt);
        return CFM_BOTAN_OK;
    case KdfFamily::Scrypt:
        if (obj->memory_cost == 0 || obj->salt.empty()) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        obj->family
            ->from_params(obj->memory_cost, 8, std::max<size_t>(obj->parallelism, 1))
            ->hash(out, password, obj->salt);
        return CFM_BOTAN_OK;
    }
    return CFM_BOTAN_ERROR;
}
FFI_GUARD

void
cfmp_kdf_destroy(Kdf *kdf)
{
    auto obj = (Kdf *) kdf;
    delete obj;
}

/*
 * symmetric cipher interface (`"symmetric"`)
 *
 * Case-insensitive and hyphen/underscore-tolerant algorithm lookup per
 * the confium-core contract. Stream modes (CTR, ChaCha20) wrap
 * Botan::StreamCipher; block modes (CFB, CBC) wrap Botan::Cipher_Mode.
 */

struct CipherAlgoInfo {
    const char *canonical_norm; // uppercase, hyphens stripped
    const char *botan_spec;
    bool        is_stream;
    uint32_t    block_size;
    uint32_t    key_size;
    uint32_t    iv_size;
};

static const CipherAlgoInfo
cipher_algorithms[] = {
  { "AES128CTR", "CTR-BE(AES-128)", true, 16, 16, 16 },
  { "AES192CTR", "CTR-BE(AES-192)", true, 16, 24, 16 },
  { "AES256CTR", "CTR-BE(AES-256)", true, 16, 32, 16 },
  { "AES128", "CTR-BE(AES-128)", true, 16, 16, 16 },
  { "AES192", "CTR-BE(AES-192)", true, 16, 24, 16 },
  { "AES256", "CTR-BE(AES-256)", true, 16, 32, 16 },
  { "CHACHA20", "ChaCha(20)", true, 1, 32, 12 },
  { "AES128CFB", "AES-128/CFB", false, 16, 16, 16 },
  { "AES192CFB", "AES-192/CFB", false, 16, 24, 16 },
  { "AES256CFB", "AES-256/CFB", false, 16, 32, 16 },
  { "AES128CBC", "AES-128/CBC/PKCS7", false, 16, 16, 16 },
  { "AES192CBC", "AES-192/CBC/PKCS7", false, 16, 24, 16 },
  { "AES256CBC", "AES-256/CBC/PKCS7", false, 16, 32, 16 },
  { "CAMELLIA128", "CTR-BE(Camellia-128)", true, 16, 16, 16 },
  { "CAMELLIA192", "CTR-BE(Camellia-192)", true, 16, 24, 16 },
  { "CAMELLIA256", "CTR-BE(Camellia-256)", true, 16, 32, 16 },
  { "TWOFISH", "CTR-BE(Twofish)", true, 16, 32, 16 },
  { "SM4", "CTR-BE(SM4)", true, 16, 16, 16 },
  { "3DES", "TripleDES/CBC/PKCS7", false, 8, 24, 8 },
  { "CAST5", "CAST-128/CBC/PKCS7", false, 8, 16, 8 },
  { "BLOWFISH", "Blowfish/CBC/PKCS7", false, 8, 16, 8 },
  { "IDEA", "IDEA/CBC/PKCS7", false, 8, 16, 8 },
};

static std::string
normalize_algo(const char *name)
{
    std::string out;
    if (name == nullptr) {
        return out;
    }
    for (const char *p = name; *p != '\0'; ++p) {
        if (*p == '-' || *p == '_') {
            continue;
        }
        out.push_back((char) std::toupper((unsigned char) *p));
    }
    return out;
}

static const CipherAlgoInfo *
cipher_algorithm_of(const char *name)
{
    const auto norm = normalize_algo(name);
    if (norm.empty()) {
        return nullptr;
    }
    for (const auto &entry : cipher_algorithms) {
        if (norm == entry.canonical_norm) {
            return &entry;
        }
    }
    return nullptr;
}

struct Cipher {
    const CipherAlgoInfo *             algo = nullptr;
    Botan::secure_vector<uint8_t>      key;
    Botan::secure_vector<uint8_t>      iv;
    std::unique_ptr<Botan::StreamCipher> stream;
    std::unique_ptr<Botan::Cipher_Mode>  mode;
    Botan::secure_vector<uint8_t>      buf;
};

static uint32_t
cipher_init_state(Cipher *obj)
{
    obj->buf.clear();
    if (obj->algo->is_stream) {
        obj->stream = Botan::StreamCipher::create(obj->algo->botan_spec);
        if (obj->stream == nullptr) {
            return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
        }
        if (!obj->stream->valid_keylength(obj->key.size())) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        obj->stream->set_key(obj->key);
        if (!obj->iv.empty()) {
            if (!obj->stream->valid_iv_length(obj->iv.size())) {
                return CFM_BOTAN_INVALID_INPUT;
            }
            obj->stream->set_iv(obj->iv);
        }
    } else {
        obj->mode = Botan::Cipher_Mode::create(obj->algo->botan_spec, Botan::Cipher_Dir::Encryption);
        if (obj->mode == nullptr) {
            return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
        }
        if (!obj->mode->valid_keylength(obj->key.size())) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        obj->mode->set_key(obj->key);
        if (!obj->mode->valid_nonce_length(obj->iv.size())) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        obj->mode->start(obj->iv);
    }
    return CFM_BOTAN_OK;
}

uint32_t
cfmp_cipher_create(const Confium *cfm,
                   Cipher **      cipher,
                   const char *   algorithm,
                   const void *   key,
                   uint32_t       key_len,
                   const void *   iv,
                   uint32_t       iv_len,
                   const Options *opts)
try {
    (void) cfm;
    (void) opts;
    if (cipher == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *cipher = nullptr;
    auto algo = cipher_algorithm_of(algorithm);
    if (algo == nullptr) {
        // report "not offered" so the runtime can try other providers
        return CFM_BOTAN_OK;
    }
    if ((key == nullptr && key_len != 0) || (iv == nullptr && iv_len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = std::make_unique<Cipher>();
    obj->algo = algo;
    auto kb = (const uint8_t *) key;
    obj->key.assign(kb, kb + key_len);
    auto ib = (const uint8_t *) iv;
    obj->iv.assign(ib, ib + iv_len);
    if (uint32_t code = cipher_init_state(obj.get())) {
        return code;
    }
    *cipher = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_cipher_block_size(const Cipher *cipher, uint32_t *out)
try {
    if (cipher == nullptr || out == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *out = cipher->algo->block_size;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_cipher_key_size(const Cipher *cipher, uint32_t *out)
try {
    if (cipher == nullptr || out == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *out = cipher->algo->key_size;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_cipher_iv_size(const Cipher *cipher, uint32_t *out)
try {
    if (cipher == nullptr || out == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *out = cipher->algo->iv_size;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_cipher_update(Cipher *       cipher,
                   const uint8_t *input,
                   uint32_t       input_len,
                   uint8_t *      output,
                   uint32_t *     output_len)
try {
    if (cipher == nullptr || output_len == nullptr ||
        (input == nullptr && input_len != 0) ||
        (output == nullptr && input_len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (cipher->algo->is_stream) {
        if (input_len > *output_len) {
            return CFM_BOTAN_BUFFER_TOO_SMALL;
        }
        cipher->stream->cipher(input, output, input_len);
        *output_len = input_len;
        return CFM_BOTAN_OK;
    }
    cipher->buf.insert(cipher->buf.end(), input, input + input_len);
    const size_t gran = cipher->mode->update_granularity();
    const size_t process = (cipher->buf.size() / gran) * gran;
    if (process == 0) {
        *output_len = 0;
        return CFM_BOTAN_OK;
    }
    Botan::secure_vector<uint8_t> chunk(cipher->buf.begin(), cipher->buf.begin() + process);
    cipher->mode->update(chunk);
    if (chunk.size() > *output_len) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(chunk.begin(), chunk.end(), output);
    *output_len = (uint32_t) chunk.size();
    cipher->buf.erase(cipher->buf.begin(), cipher->buf.begin() + process);
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_cipher_finalize(Cipher *cipher, uint8_t *output, uint32_t output_max, uint32_t *output_len)
try {
    if (cipher == nullptr || output_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (cipher->algo->is_stream) {
        *output_len = 0;
        return CFM_BOTAN_OK;
    }
    Botan::secure_vector<uint8_t> tail = cipher->buf;
    cipher->mode->finish(tail);
    if (tail.size() > output_max) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    if (!tail.empty() && output == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    std::copy(tail.begin(), tail.end(), output);
    *output_len = (uint32_t) tail.size();
    cipher->buf.clear();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_cipher_reset(Cipher *cipher)
try {
    if (cipher == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    return cipher_init_state(cipher);
}
FFI_GUARD

void
cfmp_cipher_destroy(Cipher *cipher)
{
    delete cipher;
}

/*
 * kem interface (`"kem"`)
 *
 * Pure FIPS 203 ML-KEM-512/768/1024 via Botan::PK_KEM_Encryptor /
 * PK_KEM_Decryptor ("Raw" KDF -> unmodified 32-byte FIPS 203 shared
 * secret). Keys accept SPKI/PKCS#8 DER/PEM as well as raw FIPS 203
 * encapsulation/decapsulation bytes; keypair_generate emits SPKI DER
 * for pk and PKCS#8 DER for sk so keys round-trip cleanly through
 * keyfmt as well.
 */

struct KemAlgoInfo {
    const char *confium_name;
    const char *botan_algo;
    const char *botan_param;
    uint32_t    ss_size;
    bool        is_ml_kem;
};

static const KemAlgoInfo
kem_algorithms[] = {
  { "ML-KEM-512", "ML-KEM", "ML-KEM-512", 32, true },
  { "ML-KEM-768", "ML-KEM", "ML-KEM-768", 32, true },
  { "ML-KEM-1024", "ML-KEM", "ML-KEM-1024", 32, true },
};

static const KemAlgoInfo *
kem_algorithm_of(const char *name)
{
    if (name == nullptr) {
        return nullptr;
    }
    for (const auto &entry : kem_algorithms) {
        if (std::strcmp(entry.confium_name, name) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

static std::unique_ptr<Botan::Public_Key>
load_kem_public_key(const KemAlgoInfo *algo, const uint8_t *bytes, uint32_t len)
{
    try {
        return Botan::X509::load_key(std::span(bytes, len));
    } catch (...) {
        if (algo->is_ml_kem) {
            return std::make_unique<Botan::ML_KEM_PublicKey>(
                std::span(bytes, len), Botan::ML_KEM_Mode(algo->botan_param));
        }
        throw;
    }
}

static std::unique_ptr<Botan::Private_Key>
load_kem_private_key(const KemAlgoInfo *algo, const uint8_t *bytes, uint32_t len)
{
    try {
        return Botan::PKCS8::load_key(std::span(bytes, len));
    } catch (...) {
        if (algo->is_ml_kem) {
            return std::make_unique<Botan::ML_KEM_PrivateKey>(
                std::span(bytes, len), Botan::ML_KEM_Mode(algo->botan_param));
        }
        throw;
    }
}

struct KemEncapsulator {
    const KemAlgoInfo *                algo = nullptr;
    std::unique_ptr<Botan::Public_Key> pk;
};

struct KemDecapsulator {
    const KemAlgoInfo *                 algo = nullptr;
    std::unique_ptr<Botan::Private_Key> sk;
};

uint32_t
cfmp_kem_encapsulator_create(const Confium *   cfm,
                             KemEncapsulator **enc,
                             const char *      algorithm,
                             const void *      recipient_pubkey,
                             uint32_t          pk_len,
                             const Options *   opts)
try {
    (void) cfm;
    (void) opts;
    if (enc == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *enc = nullptr;
    auto algo = kem_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_OK;
    }
    if (recipient_pubkey == nullptr || pk_len == 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = std::make_unique<KemEncapsulator>();
    obj->algo = algo;
    obj->pk = load_kem_public_key(algo, (const uint8_t *) recipient_pubkey, pk_len);
    *enc = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kem_encapsulate(KemEncapsulator *enc,
                     uint8_t *        ct_out,
                     uint32_t         ct_max,
                     uint32_t *       ct_len,
                     uint8_t *        ss_out,
                     uint32_t         ss_max,
                     uint32_t *       ss_len)
try {
    if (enc == nullptr || ct_len == nullptr || ss_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    Botan::System_RNG rng;
    Botan::PK_KEM_Encryptor kem_enc(*enc->pk, "Raw");
    const size_t need_ct = kem_enc.encapsulated_key_length();
    const size_t need_ss = kem_enc.shared_key_length(enc->algo->ss_size);
    *ct_len = (uint32_t) need_ct;
    *ss_len = (uint32_t) need_ss;
    if (ct_out == nullptr || ss_out == nullptr || ct_max < need_ct || ss_max < need_ss) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    auto res = kem_enc.encrypt(rng, enc->algo->ss_size);
    const auto &ct = res.encapsulated_shared_key();
    const auto &ss = res.shared_key();
    std::copy(ct.begin(), ct.end(), ct_out);
    std::copy(ss.begin(), ss.end(), ss_out);
    *ct_len = (uint32_t) ct.size();
    *ss_len = (uint32_t) ss.size();
    return CFM_BOTAN_OK;
}
FFI_GUARD

void
cfmp_kem_encapsulator_destroy(KemEncapsulator *enc)
{
    delete enc;
}

uint32_t
cfmp_kem_decapsulator_create(const Confium *   cfm,
                             KemDecapsulator **dec,
                             const char *      algorithm,
                             const void *      recipient_seckey,
                             uint32_t          sk_len,
                             const Options *   opts)
try {
    (void) cfm;
    (void) opts;
    if (dec == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *dec = nullptr;
    auto algo = kem_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_OK;
    }
    if (recipient_seckey == nullptr || sk_len == 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = std::make_unique<KemDecapsulator>();
    obj->algo = algo;
    obj->sk = load_kem_private_key(algo, (const uint8_t *) recipient_seckey, sk_len);
    *dec = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kem_decapsulate(KemDecapsulator *dec,
                     const uint8_t *  ciphertext,
                     uint32_t         ct_len,
                     uint8_t *        ss_out,
                     uint32_t         ss_max,
                     uint32_t *       ss_len)
try {
    if (dec == nullptr || ciphertext == nullptr || ss_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    Botan::System_RNG rng;
    Botan::PK_KEM_Decryptor kem_dec(*dec->sk, rng, "Raw");
    const size_t need_ss = kem_dec.shared_key_length(dec->algo->ss_size);
    *ss_len = (uint32_t) need_ss;
    if (ss_out == nullptr || ss_max < need_ss) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    auto ss = kem_dec.decrypt(ciphertext, ct_len, dec->algo->ss_size);
    if (ss.size() > ss_max) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(ss.begin(), ss.end(), ss_out);
    *ss_len = (uint32_t) ss.size();
    return CFM_BOTAN_OK;
}
FFI_GUARD

void
cfmp_kem_decapsulator_destroy(KemDecapsulator *dec)
{
    delete dec;
}

uint32_t
cfmp_kem_shared_secret_size(const Confium *cfm, const char *algorithm, uint32_t *out_size)
try {
    (void) cfm;
    if (out_size == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto algo = kem_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    *out_size = algo->ss_size;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_kem_keypair_generate(const Confium *cfm,
                          const char *   algorithm,
                          const uint8_t *seed_optional,
                          uint32_t       seed_len,
                          uint8_t *      pk_out,
                          uint32_t       pk_max,
                          uint32_t *     pk_len,
                          uint8_t *      sk_out,
                          uint32_t       sk_max,
                          uint32_t *     sk_len)
try {
    (void) cfm;
    (void) seed_optional;
    (void) seed_len;
    if (pk_len == nullptr || sk_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto algo = kem_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    Botan::System_RNG rng;
    auto sk = Botan::create_private_key(algo->botan_algo, rng, algo->botan_param);
    if (sk == nullptr) {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    auto pk_der = Botan::X509::BER_encode(*sk);
    auto sk_der = Botan::PKCS8::BER_encode(*sk);
    *pk_len = (uint32_t) pk_der.size();
    *sk_len = (uint32_t) sk_der.size();
    if (pk_out == nullptr || sk_out == nullptr || pk_max < pk_der.size() || sk_max < sk_der.size()) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(pk_der.begin(), pk_der.end(), pk_out);
    std::copy(sk_der.begin(), sk_der.end(), sk_out);
    return CFM_BOTAN_OK;
}
FFI_GUARD

/*
 * signature interface (`"signature"`)
 *
 * Classical (Ed25519, Ed448, ECDSA P-256/P-384/P-521/secp256k1/Brainpool,
 * RSA 2048/3072/4096) and PQC (ML-DSA-44/65/87, SLH-DSA-SHAKE-128f/128s/256s,
 * SLH-DSA-SHA2-128f/128s). Keys use standard SPKI/PKCS#8 DER/PEM (with
 * Botan::X509::load_key / PKCS8::load_key).
 */

struct SigAlgoInfo {
    const char *confium_name;
    const char *botan_algo;
    const char *botan_param;
    const char *default_padding;
    bool        accepts_hash_override;
};

static const SigAlgoInfo
sig_algorithms[] = {
  { "Ed25519", "Ed25519", "", "Pure", false },
  { "Ed448", "Ed448", "", "Pure", false },
  { "ECDSA-P256", "ECDSA", "secp256r1", "SHA-256", true },
  { "ECDSA-P384", "ECDSA", "secp384r1", "SHA-384", true },
  { "ECDSA-P521", "ECDSA", "secp521r1", "SHA-512", true },
  { "ECDSA-secp256k1", "ECDSA", "secp256k1", "SHA-256", true },
  { "ECDSA-brainpool256r1", "ECDSA", "brainpool256r1", "SHA-256", true },
  { "ECDSA-brainpool384r1", "ECDSA", "brainpool384r1", "SHA-384", true },
  { "ECDSA-brainpool512r1", "ECDSA", "brainpool512r1", "SHA-512", true },
  { "RSA-2048", "RSA", "2048", "PSSR(SHA-256)", true },
  { "RSA-3072", "RSA", "3072", "PSSR(SHA-384)", true },
  { "RSA-4096", "RSA", "4096", "PSSR(SHA-512)", true },
  { "ML-DSA-44", "ML-DSA", "ML-DSA-4x4", "", false },
  { "ML-DSA-65", "ML-DSA", "ML-DSA-6x5", "", false },
  { "ML-DSA-87", "ML-DSA", "ML-DSA-8x7", "", false },
  { "SLH-DSA-SHAKE-128f", "SLH-DSA", "SLH-DSA-SHAKE-128f", "", false },
  { "SLH-DSA-SHAKE-128s", "SLH-DSA", "SLH-DSA-SHAKE-128s", "", false },
  { "SLH-DSA-SHAKE-256s", "SLH-DSA", "SLH-DSA-SHAKE-256s", "", false },
  { "SLH-DSA-SHA2-128f", "SLH-DSA", "SLH-DSA-SHA2-128f", "", false },
  { "SLH-DSA-SHA2-128s", "SLH-DSA", "SLH-DSA-SHA2-128s", "", false },
};

static const SigAlgoInfo *
sig_algorithm_of(const char *name)
{
    if (name == nullptr) {
        return nullptr;
    }
    for (const auto &entry : sig_algorithms) {
        if (std::strcmp(entry.confium_name, name) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

static std::string
sig_padding_for(const SigAlgoInfo *algo, const std::string &hash_override)
{
    if (hash_override.empty()) {
        return algo->default_padding;
    }
    if (std::strcmp(algo->botan_algo, "RSA") == 0) {
        return "PSSR(" + hash_override + ")";
    }
    return hash_override;
}

struct Signer {
    const SigAlgoInfo *                 algo = nullptr;
    std::unique_ptr<Botan::Private_Key> sk;
    std::string                         hash_override;
    std::unique_ptr<Botan::PK_Signer>   signer;
    Botan::System_RNG                   rng;
};

struct Verifier {
    const SigAlgoInfo *                algo = nullptr;
    std::unique_ptr<Botan::Public_Key> pk;
    std::string                        hash_override;
    std::unique_ptr<Botan::PK_Verifier> verifier;
};

static void
ensure_signer_started(Signer *s)
{
    if (s->signer == nullptr) {
        s->signer = std::make_unique<Botan::PK_Signer>(
            *s->sk, s->rng, sig_padding_for(s->algo, s->hash_override));
    }
}

static void
ensure_verifier_started(Verifier *v)
{
    if (v->verifier == nullptr) {
        v->verifier = std::make_unique<Botan::PK_Verifier>(
            *v->pk, sig_padding_for(v->algo, v->hash_override));
    }
}

uint32_t
cfmp_sig_signer_create(const Confium *cfm,
                       Signer **      signer,
                       const char *   algorithm,
                       const void *   secret_key,
                       uint32_t       sk_len,
                       const Options *opts)
try {
    (void) cfm;
    (void) opts;
    if (signer == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *signer = nullptr;
    auto algo = sig_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_OK;
    }
    if (secret_key == nullptr || sk_len == 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = std::make_unique<Signer>();
    obj->algo = algo;
    obj->sk = Botan::PKCS8::load_key(std::span((const uint8_t *) secret_key, sk_len));
    *signer = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_sig_signer_set_hash(Signer *signer, const char *hash_name)
try {
    if (signer == nullptr || hash_name == nullptr || signer->signer != nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (!signer->algo->accepts_hash_override) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    signer->hash_override = hash_name;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_sig_signer_update(Signer *signer, const uint8_t *data, uint32_t len)
try {
    if (signer == nullptr || (data == nullptr && len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    ensure_signer_started(signer);
    if (len > 0) {
        signer->signer->update(data, len);
    }
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_sig_signer_finalize(Signer *signer, uint8_t *sig, uint32_t sig_max, uint32_t *sig_len)
try {
    if (signer == nullptr || sig_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    ensure_signer_started(signer);
    auto out = signer->signer->signature(signer->rng);
    *sig_len = (uint32_t) out.size();
    if (sig == nullptr || sig_max < out.size()) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(out.begin(), out.end(), sig);
    return CFM_BOTAN_OK;
}
FFI_GUARD

void
cfmp_sig_signer_destroy(Signer *signer)
{
    delete signer;
}

uint32_t
cfmp_sig_verifier_create(const Confium *cfm,
                         Verifier **    verifier,
                         const char *   algorithm,
                         const void *   public_key,
                         uint32_t       pk_len,
                         const Options *opts)
try {
    (void) cfm;
    (void) opts;
    if (verifier == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *verifier = nullptr;
    auto algo = sig_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_OK;
    }
    if (public_key == nullptr || pk_len == 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = std::make_unique<Verifier>();
    obj->algo = algo;
    obj->pk = Botan::X509::load_key(std::span((const uint8_t *) public_key, pk_len));
    *verifier = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_sig_verifier_set_hash(Verifier *verifier, const char *hash_name)
try {
    if (verifier == nullptr || hash_name == nullptr || verifier->verifier != nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    if (!verifier->algo->accepts_hash_override) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    verifier->hash_override = hash_name;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_sig_verifier_update(Verifier *verifier, const uint8_t *data, uint32_t len)
try {
    if (verifier == nullptr || (data == nullptr && len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    ensure_verifier_started(verifier);
    if (len > 0) {
        verifier->verifier->update(data, len);
    }
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_sig_verifier_finalize(Verifier *verifier, const uint8_t *sig, uint32_t sig_len)
try {
    if (verifier == nullptr || (sig == nullptr && sig_len != 0)) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    ensure_verifier_started(verifier);
    const bool ok = verifier->verifier->check_signature(sig, sig_len);
    return ok ? CFM_BOTAN_OK : CFM_BOTAN_INTEGRITY_FAILURE;
}
FFI_GUARD

void
cfmp_sig_verifier_destroy(Verifier *verifier)
{
    delete verifier;
}

uint32_t
cfmp_sig_keypair_generate(const Confium *cfm,
                          const char *   algorithm,
                          const uint8_t *seed_optional,
                          uint32_t       seed_len,
                          uint8_t *      pk_out,
                          uint32_t       pk_max,
                          uint32_t *     pk_len,
                          uint8_t *      sk_out,
                          uint32_t       sk_max,
                          uint32_t *     sk_len)
try {
    (void) cfm;
    (void) seed_optional;
    (void) seed_len;
    if (pk_len == nullptr || sk_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto algo = sig_algorithm_of(algorithm);
    if (algo == nullptr) {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    Botan::System_RNG rng;
    auto sk = Botan::create_private_key(algo->botan_algo, rng, algo->botan_param);
    if (sk == nullptr) {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    auto pk_der = Botan::X509::BER_encode(*sk);
    auto sk_der = Botan::PKCS8::BER_encode(*sk);
    *pk_len = (uint32_t) pk_der.size();
    *sk_len = (uint32_t) sk_der.size();
    if (pk_out == nullptr || sk_out == nullptr || pk_max < pk_der.size() || sk_max < sk_der.size()) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(pk_der.begin(), pk_der.end(), pk_out);
    std::copy(sk_der.begin(), sk_der.end(), sk_out);
    return CFM_BOTAN_OK;
}
FFI_GUARD

/*
 * keyfmt interface (`"keyfmt"`)
 *
 * Parses and serializes PKCS#8-DER, PKCS#8-PEM, SPKI-DER, and SPKI-PEM
 * across every key family Botan 3 supports (classical + PQC).
 * `cfmp_keyfmt_public` derives a public-only key handle (kind == 1)
 * with all secret material stripped.
 */

struct Key {
    std::unique_ptr<Botan::Private_Key> priv; // non-null => kind 2 (both)
    std::unique_ptr<Botan::Public_Key>  pub;  // non-null when priv == nullptr => kind 1 (public)

    const Botan::Public_Key &as_public() const
    {
        return priv != nullptr ? static_cast<const Botan::Public_Key &>(*priv) : *pub;
    }
};

uint32_t
cfmp_keyfmt_parse(const Confium *cfm,
                  Key **         key,
                  const char *   format,
                  const char *   algorithm_hint,
                  const uint8_t *bytes,
                  uint32_t       len,
                  const Options *opts)
try {
    (void) cfm;
    (void) algorithm_hint;
    (void) opts;
    if (key == nullptr || format == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    *key = nullptr;
    const std::string_view fmt(format);
    const bool is_pkcs8 = (fmt == "PKCS#8-DER" || fmt == "PKCS#8-PEM");
    const bool is_spki = (fmt == "SPKI-DER" || fmt == "SPKI-PEM");
    if (!is_pkcs8 && !is_spki) {
        // format not offered by this plugin
        return CFM_BOTAN_OK;
    }
    if (bytes == nullptr || len == 0) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto obj = std::make_unique<Key>();
    if (is_pkcs8) {
        obj->priv = Botan::PKCS8::load_key(std::span(bytes, len));
    } else {
        obj->pub = Botan::X509::load_key(std::span(bytes, len));
    }
    *key = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_keyfmt_serialize(const Key * key,
                      const char *format,
                      uint8_t *   out,
                      uint32_t    out_max,
                      uint32_t *  out_len)
try {
    if (key == nullptr || format == nullptr || out_len == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    const std::string_view fmt(format);
    std::vector<uint8_t> encoded;
    if (fmt == "PKCS#8-DER") {
        if (key->priv == nullptr) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        auto der = Botan::PKCS8::BER_encode(*key->priv);
        encoded.assign(der.begin(), der.end());
    } else if (fmt == "PKCS#8-PEM") {
        if (key->priv == nullptr) {
            return CFM_BOTAN_INVALID_INPUT;
        }
        auto pem = Botan::PKCS8::PEM_encode(*key->priv);
        encoded.assign(pem.begin(), pem.end());
    } else if (fmt == "SPKI-DER") {
        encoded = Botan::X509::BER_encode(key->as_public());
    } else if (fmt == "SPKI-PEM") {
        auto pem = Botan::X509::PEM_encode(key->as_public());
        encoded.assign(pem.begin(), pem.end());
    } else {
        return CFM_BOTAN_UNSUPPORTED_ALGORITHM;
    }
    *out_len = (uint32_t) encoded.size();
    if (out == nullptr || out_max < encoded.size()) {
        return CFM_BOTAN_BUFFER_TOO_SMALL;
    }
    std::copy(encoded.begin(), encoded.end(), out);
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_keyfmt_kind(const Key *key, uint32_t *out)
try {
    if (key == nullptr || out == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    // 0=secret, 1=public, 2=both (Botan Private_Key inherits Public_Key)
    *out = key->priv != nullptr ? 2u : 1u;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_keyfmt_algorithm(const Key *key, char **algorithm_out)
try {
    if (key == nullptr || algorithm_out == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    const std::string name = key->as_public().algo_name();
    char *copy = (char *) std::malloc(name.size() + 1);
    if (copy == nullptr) {
        return CFM_BOTAN_ERROR;
    }
    std::memcpy(copy, name.c_str(), name.size() + 1);
    *algorithm_out = copy;
    return CFM_BOTAN_OK;
}
FFI_GUARD

uint32_t
cfmp_keyfmt_public(const Key *key, Key **public_only_out)
try {
    if (key == nullptr || public_only_out == nullptr) {
        return CFM_BOTAN_INVALID_INPUT;
    }
    auto spki = Botan::X509::BER_encode(key->as_public());
    auto obj = std::make_unique<Key>();
    obj->pub = Botan::X509::load_key(spki);
    *public_only_out = obj.release();
    return CFM_BOTAN_OK;
}
FFI_GUARD

void
cfmp_keyfmt_destroy(Key *key)
{
    delete key;
}
