/*
 * 加密操作Hook脚本
 * ================
 *
 * 监控和分析应用的所有加密操作，包括：
 * - 加密算法使用
 * - 密钥生成和管理
 * - 哈希计算
 * - 签名验证
 * - SSL/TLS操作
 */

// 加密操作记录
const cryptoLogs = {
    cipherOperations: [],
    keyOperations: [],
    hashOperations: [],
    signatureOperations: [],
    sslOperations: [],
    randomOperations: []
};

// 常见的弱加密配置
const WEAK_CONFIGS = {
    ciphers: ['DES', 'RC4', 'RC2', 'MD5'],
    keyLengths: {
        'AES': 128,  // 小于128位被认为是弱密钥
        'RSA': 2048, // 小于2048位被认为是弱密钥
        'EC': 256    // 小于256位被认为是弱密钥
    },
    modes: ['ECB'],  // ECB模式不安全
    paddings: ['NoPadding', 'PKCS1Padding'] // 某些填充模式可能导致漏洞
};

// 工具函数
function bytesToHex(bytes) {
    const hex = [];
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i] & 0xff;
        const h = b.toString(16);
        hex.push(h.length === 1 ? '0' + h : h);
    }
    return hex.join('');
}

function bytesToBase64(bytes) {
    return Java.use('android.util.Base64').encodeToString(bytes, 0);
}

function checkWeakCrypto(algorithm, keyLength) {
    const warnings = [];

    // 检查弱算法
    for (let weak of WEAK_CONFIGS.ciphers) {
        if (algorithm.toUpperCase().includes(weak)) {
            warnings.push({
                type: 'weak_algorithm',
                algorithm: algorithm,
                severity: 'high'
            });
        }
    }

    // 检查ECB模式
    if (algorithm.includes('ECB')) {
        warnings.push({
            type: 'ecb_mode',
            algorithm: algorithm,
            severity: 'medium'
        });
    }

    // 检查密钥长度
    if (keyLength) {
        for (let [algo, minLength] of Object.entries(WEAK_CONFIGS.keyLengths)) {
            if (algorithm.includes(algo) && keyLength < minLength) {
                warnings.push({
                    type: 'weak_key_length',
                    algorithm: algorithm,
                    keyLength: keyLength,
                    recommendedLength: minLength,
                    severity: 'high'
                });
            }
        }
    }

    return warnings;
}

// Cipher Hook
function hookCipher() {
    try {
        const Cipher = Java.use('javax.crypto.Cipher');
        const IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');

        // Cipher.getInstance
        Cipher.getInstance.overload('java.lang.String').implementation = function(transformation) {
            console.log('[+] Cipher.getInstance: ' + transformation);

            const warnings = checkWeakCrypto(transformation);
            if (warnings.length > 0) {
                send({
                    type: 'crypto_warning',
                    data: {
                        method: 'Cipher.getInstance',
                        transformation: transformation,
                        warnings: warnings
                    }
                });
            }

            cryptoLogs.cipherOperations.push({
                operation: 'getInstance',
                transformation: transformation,
                timestamp: new Date().toISOString(),
                stackTrace: Java.use("android.util.Log").getStackTraceString(
                    Java.use("java.lang.Exception").$new()
                )
            });

            return this.getInstance(transformation);
        };

        // Cipher.init - 监控初始化模式和密钥
        Cipher.init.overload('int', 'java.security.Key').implementation = function(opmode, key) {
            const mode = opmode === 1 ? 'ENCRYPT' : (opmode === 2 ? 'DECRYPT' : 'OTHER');
            const keyInfo = {
                algorithm: key.getAlgorithm(),
                format: key.getFormat(),
                encoded: bytesToHex(key.getEncoded())
            };

            console.log('[+] Cipher.init: mode=' + mode + ', key=' + keyInfo.algorithm);

            cryptoLogs.cipherOperations.push({
                operation: 'init',
                mode: mode,
                key: keyInfo,
                timestamp: new Date().toISOString()
            });

            send({
                type: 'cipher_init',
                data: {
                    mode: mode,
                    keyAlgorithm: keyInfo.algorithm,
                    keyLength: key.getEncoded().length * 8
                }
            });

            return this.init(opmode, key);
        };

        // Cipher.init with IV
        Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec').implementation = function(opmode, key, params) {
            const mode = opmode === 1 ? 'ENCRYPT' : (opmode === 2 ? 'DECRYPT' : 'OTHER');
            let ivHex = null;

            if (params && params.getClass().getName() === 'javax.crypto.spec.IvParameterSpec') {
                const iv = Java.cast(params, IvParameterSpec).getIV();
                ivHex = bytesToHex(iv);

                // 检查IV重用
                console.log('[!] IV used: ' + ivHex);
            }

            cryptoLogs.cipherOperations.push({
                operation: 'init_with_iv',
                mode: mode,
                keyAlgorithm: key.getAlgorithm(),
                iv: ivHex,
                timestamp: new Date().toISOString()
            });

            return this.init(opmode, key, params);
        };

        // Cipher.doFinal
        Cipher.doFinal.overload('[B').implementation = function(input) {
            const result = this.doFinal(input);

            cryptoLogs.cipherOperations.push({
                operation: 'doFinal',
                inputLength: input.length,
                outputLength: result.length,
                timestamp: new Date().toISOString()
            });

            console.log('[+] Cipher.doFinal: input=' + input.length + ' bytes, output=' + result.length + ' bytes');

            return result;
        };

    } catch (e) {
        console.log('[-] Cipher hook error: ' + e);
    }
}

// MessageDigest Hook
function hookMessageDigest() {
    try {
        const MessageDigest = Java.use('java.security.MessageDigest');

        MessageDigest.getInstance.overload('java.lang.String').implementation = function(algorithm) {
            console.log('[+] MessageDigest.getInstance: ' + algorithm);

            if (algorithm.toUpperCase() === 'MD5' || algorithm.toUpperCase() === 'SHA1') {
                send({
                    type: 'crypto_warning',
                    data: {
                        method: 'MessageDigest.getInstance',
                        algorithm: algorithm,
                        warning: 'Weak hash algorithm detected',
                        severity: 'medium'
                    }
                });
            }

            cryptoLogs.hashOperations.push({
                operation: 'getInstance',
                algorithm: algorithm,
                timestamp: new Date().toISOString()
            });

            return this.getInstance(algorithm);
        };

        MessageDigest.digest.overload().implementation = function() {
            const result = this.digest();
            const algorithm = this.getAlgorithm();

            cryptoLogs.hashOperations.push({
                operation: 'digest',
                algorithm: algorithm,
                hashHex: bytesToHex(result),
                timestamp: new Date().toISOString()
            });

            console.log('[+] MessageDigest.digest: ' + algorithm + ' = ' + bytesToHex(result));

            return result;
        };

    } catch (e) {
        console.log('[-] MessageDigest hook error: ' + e);
    }
}

// KeyGenerator Hook
function hookKeyGenerator() {
    try {
        const KeyGenerator = Java.use('javax.crypto.KeyGenerator');
        const SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        const KeyPairGenerator = Java.use('java.security.KeyPairGenerator');

        // KeyGenerator
        KeyGenerator.getInstance.overload('java.lang.String').implementation = function(algorithm) {
            console.log('[+] KeyGenerator.getInstance: ' + algorithm);

            cryptoLogs.keyOperations.push({
                operation: 'KeyGenerator.getInstance',
                algorithm: algorithm,
                timestamp: new Date().toISOString()
            });

            return this.getInstance(algorithm);
        };

        KeyGenerator.init.overload('int').implementation = function(keysize) {
            const algorithm = this.getAlgorithm();
            console.log('[+] KeyGenerator.init: ' + algorithm + ', keysize=' + keysize);

            const warnings = checkWeakCrypto(algorithm, keysize);
            if (warnings.length > 0) {
                send({
                    type: 'crypto_warning',
                    data: {
                        method: 'KeyGenerator.init',
                        algorithm: algorithm,
                        keysize: keysize,
                        warnings: warnings
                    }
                });
            }

            cryptoLogs.keyOperations.push({
                operation: 'KeyGenerator.init',
                algorithm: algorithm,
                keysize: keysize,
                timestamp: new Date().toISOString()
            });

            return this.init(keysize);
        };

        // SecretKeySpec
        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, algorithm) {
            const keyHex = bytesToHex(key);
            console.log('[+] SecretKeySpec: ' + algorithm + ', keyLength=' + key.length * 8);

            cryptoLogs.keyOperations.push({
                operation: 'SecretKeySpec.init',
                algorithm: algorithm,
                keyLength: key.length * 8,
                keyHex: keyHex,
                timestamp: new Date().toISOString()
            });

            // 检查硬编码密钥
            const stackTrace = Java.use("android.util.Log").getStackTraceString(
                Java.use("java.lang.Exception").$new()
            );

            if (stackTrace.includes('.java:') && !stackTrace.includes('KeyGenerator')) {
                send({
                    type: 'crypto_warning',
                    data: {
                        method: 'SecretKeySpec',
                        warning: 'Possible hardcoded key detected',
                        algorithm: algorithm,
                        keyLength: key.length * 8,
                        severity: 'high'
                    }
                });
            }

            return this.$init(key, algorithm);
        };

        // KeyPairGenerator
        KeyPairGenerator.getInstance.overload('java.lang.String').implementation = function(algorithm) {
            console.log('[+] KeyPairGenerator.getInstance: ' + algorithm);

            cryptoLogs.keyOperations.push({
                operation: 'KeyPairGenerator.getInstance',
                algorithm: algorithm,
                timestamp: new Date().toISOString()
            });

            return this.getInstance(algorithm);
        };

        KeyPairGenerator.initialize.overload('int').implementation = function(keysize) {
            const algorithm = this.getAlgorithm();
            console.log('[+] KeyPairGenerator.initialize: ' + algorithm + ', keysize=' + keysize);

            const warnings = checkWeakCrypto(algorithm, keysize);
            if (warnings.length > 0) {
                send({
                    type: 'crypto_warning',
                    data: {
                        method: 'KeyPairGenerator.initialize',
                        algorithm: algorithm,
                        keysize: keysize,
                        warnings: warnings
                    }
                });
            }

            return this.initialize(keysize);
        };

    } catch (e) {
        console.log('[-] KeyGenerator hook error: ' + e);
    }
}

// Signature Hook
function hookSignature() {
    try {
        const Signature = Java.use('java.security.Signature');

        Signature.getInstance.overload('java.lang.String').implementation = function(algorithm) {
            console.log('[+] Signature.getInstance: ' + algorithm);

            cryptoLogs.signatureOperations.push({
                operation: 'getInstance',
                algorithm: algorithm,
                timestamp: new Date().toISOString()
            });

            return this.getInstance(algorithm);
        };

        Signature.verify.overload('[B').implementation = function(signature) {
            const result = this.verify(signature);
            const algorithm = this.getAlgorithm();

            cryptoLogs.signatureOperations.push({
                operation: 'verify',
                algorithm: algorithm,
                result: result,
                signatureHex: bytesToHex(signature),
                timestamp: new Date().toISOString()
            });

            console.log('[+] Signature.verify: ' + algorithm + ', result=' + result);

            send({
                type: 'signature_verify',
                data: {
                    algorithm: algorithm,
                    result: result
                }
            });

            return result;
        };

    } catch (e) {
        console.log('[-] Signature hook error: ' + e);
    }
}

// SecureRandom Hook
function hookSecureRandom() {
    try {
        const SecureRandom = Java.use('java.security.SecureRandom');
        const Random = Java.use('java.util.Random');

        // 检测使用普通Random而非SecureRandom
        Random.$init.overload().implementation = function() {
            console.log('[!] Warning: java.util.Random used instead of SecureRandom');

            send({
                type: 'crypto_warning',
                data: {
                    method: 'Random',
                    warning: 'Insecure random number generator used',
                    severity: 'medium'
                }
            });

            cryptoLogs.randomOperations.push({
                operation: 'Random.init',
                secure: false,
                timestamp: new Date().toISOString()
            });

            return this.$init();
        };

        SecureRandom.$init.overload().implementation = function() {
            console.log('[+] SecureRandom initialized');

            cryptoLogs.randomOperations.push({
                operation: 'SecureRandom.init',
                secure: true,
                timestamp: new Date().toISOString()
            });

            return this.$init();
        };

    } catch (e) {
        console.log('[-] SecureRandom hook error: ' + e);
    }
}

// SSL/TLS Hook
function hookSSL() {
    try {
        // SSLContext
        const SSLContext = Java.use('javax.net.ssl.SSLContext');

        SSLContext.getInstance.overload('java.lang.String').implementation = function(protocol) {
            console.log('[+] SSLContext.getInstance: ' + protocol);

            // 检查旧版本SSL/TLS
            if (protocol.includes('SSL') || protocol === 'TLSv1' || protocol === 'TLSv1.1') {
                send({
                    type: 'crypto_warning',
                    data: {
                        method: 'SSLContext.getInstance',
                        protocol: protocol,
                        warning: 'Outdated SSL/TLS protocol',
                        severity: 'high'
                    }
                });
            }

            cryptoLogs.sslOperations.push({
                operation: 'SSLContext.getInstance',
                protocol: protocol,
                timestamp: new Date().toISOString()
            });

            return this.getInstance(protocol);
        };

        // TrustManager - 检测不安全的证书验证
        const X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        const TrustManager = Java.use('javax.net.ssl.TrustManager');

        // 监控自定义TrustManager实现
        const TrustManagerImpl = Java.registerClass({
            name: 'com.frida.TrustManagerMonitor',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function(chain, authType) {
                    console.log('[!] checkClientTrusted called');
                },
                checkServerTrusted: function(chain, authType) {
                    console.log('[!] checkServerTrusted called - potential certificate validation bypass');
                    send({
                        type: 'crypto_warning',
                        data: {
                            method: 'checkServerTrusted',
                            warning: 'Custom TrustManager detected - possible cert validation bypass',
                            severity: 'critical'
                        }
                    });
                },
                getAcceptedIssuers: function() {
                    return Java.array('java.security.cert.X509Certificate', []);
                }
            }
        });

    } catch (e) {
        console.log('[-] SSL hook error: ' + e);
    }
}

// 密钥存储Hook
function hookKeyStore() {
    try {
        const KeyStore = Java.use('java.security.KeyStore');

        KeyStore.getInstance.overload('java.lang.String').implementation = function(type) {
            console.log('[+] KeyStore.getInstance: ' + type);

            cryptoLogs.keyOperations.push({
                operation: 'KeyStore.getInstance',
                type: type,
                timestamp: new Date().toISOString()
            });

            return this.getInstance(type);
        };

        KeyStore.load.overload('java.io.InputStream', '[C').implementation = function(stream, password) {
            console.log('[+] KeyStore.load called');

            if (password) {
                console.log('[!] KeyStore password length: ' + password.length);
            }

            cryptoLogs.keyOperations.push({
                operation: 'KeyStore.load',
                hasPassword: password !== null,
                timestamp: new Date().toISOString()
            });

            return this.load(stream, password);
        };

    } catch (e) {
        console.log('[-] KeyStore hook error: ' + e);
    }
}

// RPC导出函数
rpc.exports = {
    // 获取所有加密日志
    getCryptoLogs: function() {
        return cryptoLogs;
    },

    // 清空日志
    clearLogs: function() {
        cryptoLogs.cipherOperations = [];
        cryptoLogs.keyOperations = [];
        cryptoLogs.hashOperations = [];
        cryptoLogs.signatureOperations = [];
        cryptoLogs.sslOperations = [];
        cryptoLogs.randomOperations = [];
        return { success: true };
    },

    // 获取加密统计
    getCryptoStats: function() {
        const stats = {
            totalOperations: 0,
            algorithmUsage: {},
            weakCryptoCount: 0,
            warnings: []
        };

        // 统计各种操作
        for (let category of Object.keys(cryptoLogs)) {
            stats.totalOperations += cryptoLogs[category].length;

            for (let op of cryptoLogs[category]) {
                if (op.algorithm) {
                    stats.algorithmUsage[op.algorithm] = (stats.algorithmUsage[op.algorithm] || 0) + 1;
                }
            }
        }

        return stats;
    },

    // 检查特定算法使用
    checkAlgorithmUsage: function(algorithm) {
        const usage = [];

        for (let category of Object.keys(cryptoLogs)) {
            for (let op of cryptoLogs[category]) {
                if (op.algorithm && op.algorithm.includes(algorithm)) {
                    usage.push({
                        category: category,
                        operation: op
                    });
                }
            }
        }

        return usage;
    }
};

// 主函数
Java.perform(function() {
    console.log('[+] Crypto Hooks starting...');

    // Hook所有加密相关API
    hookCipher();
    hookMessageDigest();
    hookKeyGenerator();
    hookSignature();
    hookSecureRandom();
    hookSSL();
    hookKeyStore();

    console.log('[+] Crypto Hooks initialized successfully');

    // 发送初始化完成消息
    send({
        type: 'crypto_monitor_ready',
        data: {
            timestamp: new Date().toISOString(),
            categories: Object.keys(cryptoLogs)
        }
    });
});
