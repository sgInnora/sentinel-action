/**
 * Innora-Sentinel 通用加密监控脚本
 * ========================================
 * 版本: 1.0.0
 * 日期: 2026-02-07
 *
 * 功能:
 *   - 监控所有 javax.crypto.Cipher 操作
 *   - 捕获 AES/DES/RSA/ChaCha20 密钥和IV
 *   - 监控 MessageDigest (MD5/SHA)
 *   - 监控 Signature (ECDSA/RSA/Ed25519)
 *   - 监控 Mac (HMAC)
 *   - 监控 KeyStore 操作
 *   - 监控 SecureRandom
 *   - 监控 PBKDF2/SCrypt 密钥派生
 *
 * 用法:
 *   需要先加载 anti_detection_bypass.js，然后加载本脚本
 *   frida -U -f <package> -l anti_detection_bypass.js -l crypto_monitor.js --no-pause
 */

"use strict";

// ============================================================
// 工具函数
// ============================================================

function toHex(byteArray) {
    if (!byteArray) return "null";
    try {
        var hex = "";
        for (var i = 0; i < byteArray.length; i++) {
            var b = (byteArray[i] & 0xFF).toString(16);
            hex += (b.length === 1 ? "0" : "") + b;
        }
        return hex;
    } catch (e) {
        return "<error: " + e + ">";
    }
}

function toBase64(byteArray) {
    if (!byteArray) return "null";
    try {
        var Base64 = Java.use("android.util.Base64");
        return Base64.encodeToString(byteArray, 2); // NO_WRAP
    } catch (e) {
        return toHex(byteArray);
    }
}

function getStackTrace() {
    try {
        return Java.use("android.util.Log")
            .getStackTraceString(Java.use("java.lang.Exception").$new())
            .substring(0, 500);
    } catch (e) {
        return "";
    }
}

var cryptoLog = [];

function logCrypto(type, data) {
    var entry = {
        timestamp: Date.now(),
        type: type,
        data: data,
    };
    cryptoLog.push(entry);
    send(entry);
}

// ============================================================
// 加密监控 - Cipher
// ============================================================
function hookCipher() {
    try {
        var Cipher = Java.use("javax.crypto.Cipher");

        // Cipher.getInstance
        Cipher.getInstance.overload("java.lang.String").implementation = function (algo) {
            logCrypto("CIPHER_GET_INSTANCE", {
                algorithm: algo,
                stack: getStackTrace(),
            });
            return this.getInstance(algo);
        };

        // Cipher.init - Key only
        Cipher.init.overload("int", "java.security.Key").implementation = function (mode, key) {
            logCrypto("CIPHER_INIT", {
                algorithm: this.getAlgorithm(),
                mode: mode === 1 ? "ENCRYPT" : "DECRYPT",
                key_algo: key.getAlgorithm(),
                key_hex: toHex(key.getEncoded()),
                key_b64: toBase64(key.getEncoded()),
            });
            return this.init(mode, key);
        };

        // Cipher.init - Key + AlgorithmParameterSpec (IV)
        Cipher.init.overload("int", "java.security.Key", "java.security.spec.AlgorithmParameterSpec").implementation = function (mode, key, params) {
            var iv = "null";
            try {
                var IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
                if (IvParameterSpec.class.isInstance(params)) {
                    iv = toHex(Java.cast(params, IvParameterSpec).getIV());
                }
            } catch (e) { }

            logCrypto("CIPHER_INIT_IV", {
                algorithm: this.getAlgorithm(),
                mode: mode === 1 ? "ENCRYPT" : "DECRYPT",
                key_algo: key.getAlgorithm(),
                key_hex: toHex(key.getEncoded()),
                key_b64: toBase64(key.getEncoded()),
                iv_hex: iv,
            });
            return this.init(mode, key, params);
        };

        // Cipher.doFinal
        Cipher.doFinal.overload("[B").implementation = function (input) {
            var output = this.doFinal(input);
            logCrypto("CIPHER_DOFINAL", {
                algorithm: this.getAlgorithm(),
                input_len: input ? input.length : 0,
                input_hex: toHex(input),
                output_len: output ? output.length : 0,
                output_hex: toHex(output),
            });
            return output;
        };

        // Cipher.doFinal (no args)
        Cipher.doFinal.overload().implementation = function () {
            var output = this.doFinal();
            logCrypto("CIPHER_DOFINAL_EMPTY", {
                algorithm: this.getAlgorithm(),
                output_hex: toHex(output),
            });
            return output;
        };

        console.log("[CRYPTO] Cipher hooks installed");
    } catch (e) {
        console.log("[CRYPTO] Cipher hook error: " + e);
    }
}

// ============================================================
// 加密监控 - SecretKeySpec
// ============================================================
function hookSecretKeySpec() {
    try {
        var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
        SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function (key, algo) {
            logCrypto("SECRET_KEY_SPEC", {
                algorithm: algo,
                key_hex: toHex(key),
                key_b64: toBase64(key),
                key_len: key.length,
            });
            return this.$init(key, algo);
        };
        console.log("[CRYPTO] SecretKeySpec hooks installed");
    } catch (e) {
        console.log("[CRYPTO] SecretKeySpec hook error: " + e);
    }
}

// ============================================================
// 加密监控 - IvParameterSpec
// ============================================================
function hookIvParameterSpec() {
    try {
        var IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
        IvParameterSpec.$init.overload("[B").implementation = function (iv) {
            logCrypto("IV_SPEC", {
                iv_hex: toHex(iv),
                iv_len: iv.length,
            });
            return this.$init(iv);
        };
        console.log("[CRYPTO] IvParameterSpec hooks installed");
    } catch (e) { }
}

// ============================================================
// 加密监控 - MessageDigest (Hash)
// ============================================================
function hookMessageDigest() {
    try {
        var MessageDigest = Java.use("java.security.MessageDigest");

        MessageDigest.getInstance.overload("java.lang.String").implementation = function (algo) {
            logCrypto("DIGEST_GET_INSTANCE", { algorithm: algo });
            return this.getInstance(algo);
        };

        MessageDigest.digest.overload("[B").implementation = function (input) {
            var output = this.digest(input);
            logCrypto("DIGEST", {
                algorithm: this.getAlgorithm(),
                input_len: input ? input.length : 0,
                input_hex: input && input.length <= 256 ? toHex(input) : "<" + input.length + " bytes>",
                output_hex: toHex(output),
            });
            return output;
        };

        MessageDigest.digest.overload().implementation = function () {
            var output = this.digest();
            logCrypto("DIGEST_FINAL", {
                algorithm: this.getAlgorithm(),
                output_hex: toHex(output),
            });
            return output;
        };

        console.log("[CRYPTO] MessageDigest hooks installed");
    } catch (e) { }
}

// ============================================================
// 加密监控 - Signature
// ============================================================
function hookSignature() {
    try {
        var Signature = Java.use("java.security.Signature");

        Signature.getInstance.overload("java.lang.String").implementation = function (algo) {
            logCrypto("SIGNATURE_GET_INSTANCE", { algorithm: algo });
            return this.getInstance(algo);
        };

        Signature.sign.overload().implementation = function () {
            var output = this.sign();
            logCrypto("SIGNATURE_SIGN", {
                algorithm: this.getAlgorithm(),
                signature_hex: toHex(output),
            });
            return output;
        };

        Signature.verify.overload("[B").implementation = function (sig) {
            var result = this.verify(sig);
            logCrypto("SIGNATURE_VERIFY", {
                algorithm: this.getAlgorithm(),
                signature_hex: toHex(sig),
                result: result,
            });
            return result;
        };

        console.log("[CRYPTO] Signature hooks installed");
    } catch (e) { }
}

// ============================================================
// 加密监控 - Mac (HMAC)
// ============================================================
function hookMac() {
    try {
        var Mac = Java.use("javax.crypto.Mac");

        Mac.getInstance.overload("java.lang.String").implementation = function (algo) {
            logCrypto("MAC_GET_INSTANCE", { algorithm: algo });
            return this.getInstance(algo);
        };

        Mac.init.overload("java.security.Key").implementation = function (key) {
            logCrypto("MAC_INIT", {
                algorithm: this.getAlgorithm(),
                key_hex: toHex(key.getEncoded()),
            });
            return this.init(key);
        };

        Mac.doFinal.overload("[B").implementation = function (input) {
            var output = this.doFinal(input);
            logCrypto("MAC_DOFINAL", {
                algorithm: this.getAlgorithm(),
                input_hex: input && input.length <= 256 ? toHex(input) : "<" + input.length + " bytes>",
                output_hex: toHex(output),
            });
            return output;
        };

        console.log("[CRYPTO] Mac hooks installed");
    } catch (e) { }
}

// ============================================================
// 加密监控 - KeyStore
// ============================================================
function hookKeyStore() {
    try {
        var KeyStore = Java.use("java.security.KeyStore");

        KeyStore.getInstance.overload("java.lang.String").implementation = function (type) {
            logCrypto("KEYSTORE_GET_INSTANCE", { type: type });
            return this.getInstance(type);
        };

        KeyStore.getKey.overload("java.lang.String", "[C").implementation = function (alias, password) {
            var key = this.getKey(alias, password);
            logCrypto("KEYSTORE_GET_KEY", {
                alias: alias,
                key_algo: key ? key.getAlgorithm() : "null",
            });
            return key;
        };

        console.log("[CRYPTO] KeyStore hooks installed");
    } catch (e) { }
}

// ============================================================
// 加密监控 - PBKDF2 / SecretKeyFactory
// ============================================================
function hookKeyDerivation() {
    try {
        var SecretKeyFactory = Java.use("javax.crypto.SecretKeyFactory");

        SecretKeyFactory.generateSecret.overload("java.security.spec.KeySpec").implementation = function (spec) {
            var key = this.generateSecret(spec);
            try {
                var PBEKeySpec = Java.use("javax.crypto.spec.PBEKeySpec");
                if (PBEKeySpec.class.isInstance(spec)) {
                    var pbeSpec = Java.cast(spec, PBEKeySpec);
                    logCrypto("KEY_DERIVATION", {
                        algorithm: this.getAlgorithm(),
                        iteration_count: pbeSpec.getIterationCount(),
                        key_length: pbeSpec.getKeyLength(),
                        salt_hex: toHex(pbeSpec.getSalt()),
                        derived_key_hex: toHex(key.getEncoded()),
                    });
                }
            } catch (e) {
                logCrypto("KEY_DERIVATION", {
                    algorithm: this.getAlgorithm(),
                    derived_key_hex: toHex(key.getEncoded()),
                });
            }
            return key;
        };

        console.log("[CRYPTO] KeyDerivation hooks installed");
    } catch (e) { }
}

// ============================================================
// 加密监控 - SecureRandom
// ============================================================
function hookSecureRandom() {
    try {
        var SecureRandom = Java.use("java.security.SecureRandom");

        SecureRandom.nextBytes.overload("[B").implementation = function (bytes) {
            this.nextBytes(bytes);
            logCrypto("SECURE_RANDOM", {
                length: bytes.length,
                output_hex: bytes.length <= 64 ? toHex(bytes) : "<" + bytes.length + " bytes>",
            });
        };

        console.log("[CRYPTO] SecureRandom hooks installed");
    } catch (e) { }
}

// ============================================================
// 主入口
// ============================================================
function startCryptoMonitor() {
    console.log("========================================");
    console.log("  Innora-Sentinel Crypto Monitor");
    console.log("  Version 1.0.0 | 2026-02-07");
    console.log("========================================");

    Java.perform(function () {
        hookCipher();
        hookSecretKeySpec();
        hookIvParameterSpec();
        hookMessageDigest();
        hookSignature();
        hookMac();
        hookKeyStore();
        hookKeyDerivation();
        hookSecureRandom();

        console.log("[+] All crypto monitors active");
        console.log("[+] Waiting for crypto operations...");
    });
}

// 延迟启动（等待bypass脚本生效）
setTimeout(startCryptoMonitor, 2000);
