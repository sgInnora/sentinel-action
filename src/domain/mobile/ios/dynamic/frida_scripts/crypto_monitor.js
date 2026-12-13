/*
 * crypto_monitor.js
 * iOS应用加密API监控脚本
 *
 * 此脚本监控iOS应用对加密相关API的调用，包括：
 * - CommonCrypto加密函数
 * - Security框架中的加密操作
 * - 密钥管理和证书操作
 * - 随机数生成
 * - 哈希函数
 *
 * 作者: Innora安全研究团队
 * 日期: 2025-04-12
 */

(function() {
    'use strict';

    // 存储监控数据
    const cryptoData = {
        algorithms_used: [],
        possible_hardcoded_keys: [],
        key_derivation: [],
        random_generation: [],
        certificate_operations: []
    };

    // 日志输出函数
    function log(message) {
        console.log("[CryptoMonitor] " + message);
    }

    // 将数据保存到全局变量
    function saveData() {
        if (!global.behaviorData) {
            global.behaviorData = {};
        }
        global.behaviorData.crypto = cryptoData;
    }

    // 添加使用的加密算法
    function addAlgorithm(algorithm, details) {
        // 避免重复记录
        for (let i = 0; i < cryptoData.algorithms_used.length; i++) {
            if (cryptoData.algorithms_used[i].algorithm === algorithm) {
                // 更新使用次数
                cryptoData.algorithms_used[i].count++;
                saveData();
                return;
            }
        }

        // 添加新记录
        cryptoData.algorithms_used.push({
            algorithm: algorithm,
            details: details,
            count: 1,
            first_used: new Date().toISOString(),
            last_used: new Date().toISOString()
        });

        log(`检测到加密算法使用: ${algorithm}`);
        saveData();
    }

    // 添加可能的硬编码密钥
    function addHardcodedKey(source, key) {
        // 检查是否已存在相同的密钥
        for (let i = 0; i < cryptoData.possible_hardcoded_keys.length; i++) {
            if (cryptoData.possible_hardcoded_keys[i].key === key) {
                return;
            }
        }

        // 添加新记录
        cryptoData.possible_hardcoded_keys.push({
            source: source,
            key: key,
            detected_at: new Date().toISOString()
        });

        log(`检测到可能的硬编码密钥: ${source}`);
        saveData();
    }

    // 监控CommonCrypto加密函数
    function monitorCommonCrypto() {
        log("开始监控CommonCrypto...");

        // 算法映射
        const algMap = {
            0: "AES-ECB",
            1: "AES-CBC",
            2: "AES-CFB",
            3: "AES-CTR",
            4: "AES-OFB",
            5: "AES-XTS",
            6: "AES-GCM",
            7: "DES-ECB",
            8: "DES-CBC",
            9: "DES-CFB",
            10: "DES-CTR",
            11: "DES-OFB",
            12: "3DES-ECB",
            13: "3DES-CBC",
            14: "3DES-CFB",
            15: "3DES-CTR",
            16: "3DES-OFB",
            17: "RC4",
            18: "RC2-ECB",
            19: "RC2-CBC",
            20: "RC2-CFB",
            21: "RC2-CTR",
            22: "RC2-OFB",
            23: "BLOWFISH-ECB",
            24: "BLOWFISH-CBC",
            25: "CAST-ECB",
            26: "CAST-CBC"
        };

        // 监控CCCrypt函数 (主要加密/解密函数)
        const CCCrypt = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
        if (CCCrypt) {
            Interceptor.attach(CCCrypt, {
                onEnter: function(args) {
                    // 参数: op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved
                    const op = args[0].toInt32();          // 0: encrypt, 1: decrypt
                    const alg = args[1].toInt32();         // 算法类型
                    const keyPtr = args[3];                // 密钥指针
                    const keyLength = args[4].toInt32();   // 密钥长度
                    const ivPtr = args[5];                 // IV指针

                    // 获取算法名称
                    const algName = algMap[alg] || `未知算法(${alg})`;
                    const operation = op === 0 ? "加密" : "解密";

                    log(`检测到${operation}操作: ${algName}, 密钥长度: ${keyLength}`);

                    // 记录算法使用
                    addAlgorithm(algName, {
                        operation: operation,
                        keyLength: keyLength,
                        hasIV: ivPtr.isNull() ? false : true
                    });

                    // 检查是否存在硬编码密钥
                    if (!keyPtr.isNull() && keyLength > 0) {
                        // 获取密钥的前16个字节作为指纹
                        let keyBytes = [];
                        for (let i = 0; i < Math.min(keyLength, 16); i++) {
                            keyBytes.push(keyPtr.add(i).readU8().toString(16).padStart(2, '0'));
                        }
                        const keyFingerprint = keyBytes.join('');

                        // 检查密钥是否像是硬编码的
                        // 这里使用一个简单的启发式：第一次使用时记录，后续相同密钥再次出现时，认为可能是硬编码的
                        this.keyFingerprint = keyFingerprint;
                    }
                },
                onLeave: function(retval) {
                    // 如果密钥指纹存在，检查是否是硬编码密钥
                    if (this.keyFingerprint) {
                        addHardcodedKey("CCCrypt", this.keyFingerprint);
                    }
                }
            });
        }

        // 监控哈希函数 (MD5, SHA1, SHA256等)
        ["CC_MD5", "CC_SHA1", "CC_SHA256", "CC_SHA384", "CC_SHA512"].forEach(function(func) {
            const funcPtr = Module.findExportByName("libcommonCrypto.dylib", func);
            if (funcPtr) {
                Interceptor.attach(funcPtr, {
                    onEnter: function(args) {
                        const dataPtr = args[0];      // 数据指针
                        const len = args[1].toInt32(); // 数据长度

                        log(`检测到哈希操作: ${func}, 数据长度: ${len}`);

                        // 记录算法使用
                        addAlgorithm(func, {
                            dataLength: len
                        });
                    }
                });
            }
        });

        // 监控HMAC函数
        const CCHmac = Module.findExportByName("libcommonCrypto.dylib", "CCHmac");
        if (CCHmac) {
            Interceptor.attach(CCHmac, {
                onEnter: function(args) {
                    // 参数: algorithm, key, keyLength, data, dataLength, macOut
                    const alg = args[0].toInt32();     // 算法类型
                    const keyPtr = args[1];            // 密钥指针
                    const keyLength = args[2].toInt32(); // 密钥长度

                    // 算法映射
                    const hmacAlgMap = {
                        0: "HMAC-MD5",
                        1: "HMAC-SHA1",
                        2: "HMAC-SHA224",
                        3: "HMAC-SHA256",
                        4: "HMAC-SHA384",
                        5: "HMAC-SHA512"
                    };

                    const algName = hmacAlgMap[alg] || `未知HMAC算法(${alg})`;

                    log(`检测到HMAC操作: ${algName}, 密钥长度: ${keyLength}`);

                    // 记录算法使用
                    addAlgorithm(algName, {
                        keyLength: keyLength
                    });

                    // 检查是否存在硬编码密钥
                    if (!keyPtr.isNull() && keyLength > 0) {
                        // 获取密钥的前16个字节作为指纹
                        let keyBytes = [];
                        for (let i = 0; i < Math.min(keyLength, 16); i++) {
                            keyBytes.push(keyPtr.add(i).readU8().toString(16).padStart(2, '0'));
                        }
                        const keyFingerprint = keyBytes.join('');

                        // 记录可能的硬编码密钥
                        addHardcodedKey("CCHmac", keyFingerprint);
                    }
                }
            });
        }

        // 监控密钥生成函数
        const CCKeyDerivationPBKDF = Module.findExportByName("libcommonCrypto.dylib", "CCKeyDerivationPBKDF");
        if (CCKeyDerivationPBKDF) {
            Interceptor.attach(CCKeyDerivationPBKDF, {
                onEnter: function(args) {
                    // 参数: algorithm, password, passwordLen, salt, saltLen, prf, rounds, derivedKey, derivedKeyLen
                    const alg = args[0].toInt32();           // 算法类型
                    const passwordPtr = args[1];             // 密码指针
                    const passwordLen = args[2].toInt32();   // 密码长度
                    const saltPtr = args[3];                 // 盐值指针
                    const saltLen = args[4].toInt32();       // 盐值长度
                    const prf = args[5].toInt32();           // 伪随机函数
                    const rounds = args[6].toInt32();        // 迭代次数

                    // 算法映射
                    const kdfAlgMap = {
                        0: "PBKDF2"
                    };

                    const prfMap = {
                        1: "HMAC-SHA1",
                        2: "HMAC-SHA224",
                        3: "HMAC-SHA256",
                        4: "HMAC-SHA384",
                        5: "HMAC-SHA512"
                    };

                    const algName = kdfAlgMap[alg] || `未知KDF算法(${alg})`;
                    const prfName = prfMap[prf] || `未知PRF(${prf})`;

                    log(`检测到密钥派生: ${algName} with ${prfName}, 迭代次数: ${rounds}`);

                    // 记录密钥派生信息
                    cryptoData.key_derivation.push({
                        algorithm: algName,
                        prf: prfName,
                        rounds: rounds,
                        passwordLength: passwordLen,
                        saltLength: saltLen,
                        timestamp: new Date().toISOString()
                    });

                    saveData();
                }
            });
        }
    }

    // 监控Security框架加密操作
    function monitorSecurityFramework() {
        log("开始监控Security框架...");

        // 监控证书操作
        ["SecCertificateCreateWithData", "SecTrustEvaluate", "SecPolicyCreateSSL", "SecTrustSetPolicies"].forEach(function(func) {
            const funcPtr = Module.findExportByName("Security", func);
            if (funcPtr) {
                Interceptor.attach(funcPtr, {
                    onEnter: function(args) {
                        log(`检测到证书操作: ${func}`);

                        // 记录证书操作
                        cryptoData.certificate_operations.push({
                            operation: func,
                            timestamp: new Date().toISOString()
                        });

                        saveData();
                    }
                });
            }
        });

        // 监控随机数生成
        const SecRandomCopyBytes = Module.findExportByName("Security", "SecRandomCopyBytes");
        if (SecRandomCopyBytes) {
            Interceptor.attach(SecRandomCopyBytes, {
                onEnter: function(args) {
                    // 参数: rnd, count, bytes
                    const count = args[1].toInt32();  // 随机字节数

                    log(`检测到随机数生成: ${count} 字节`);

                    // 记录随机数生成
                    cryptoData.random_generation.push({
                        source: "SecRandomCopyBytes",
                        bytes: count,
                        timestamp: new Date().toISOString()
                    });

                    saveData();
                }
            });
        }

        // 监控密钥操作
        ["SecKeyCreateSignature", "SecKeyVerifySignature", "SecKeyEncrypt", "SecKeyDecrypt"].forEach(function(func) {
            const funcPtr = Module.findExportByName("Security", func);
            if (funcPtr) {
                Interceptor.attach(funcPtr, {
                    onEnter: function(args) {
                        const key = new ObjC.Object(args[0]);  // SecKey对象

                        let algorithm = "未知";
                        if (args[1]) {
                            try {
                                const algParams = new ObjC.Object(args[1]);
                                algorithm = algParams.toString();
                            } catch (e) { }
                        }

                        log(`检测到安全密钥操作: ${func}, 算法: ${algorithm}`);

                        // 记录算法使用
                        addAlgorithm("SecKey-" + func.replace("SecKey", ""), {
                            algorithm: algorithm
                        });
                    }
                });
            }
        });
    }

    // 监控自定义加密实现
    function monitorCustomCrypto() {
        log("开始监控自定义加密实现...");

        // 寻找可能的自定义加密类或方法
        const cryptoClassPatterns = ["Crypto", "AES", "RSA", "DES", "Encrypt", "Decrypt", "Hash", "MD5", "SHA"];

        for (const className in ObjC.classes) {
            // 检查类名是否包含加密相关关键词
            const matchedPattern = cryptoClassPatterns.find(pattern => className.includes(pattern));
            if (matchedPattern) {
                log(`发现可能的加密相关类: ${className}`);

                // 检查类的方法
                const methods = ObjC.classes[className].$methods;

                for (const method of methods) {
                    // 检查方法名是否包含加密相关关键词
                    const matchedMethodPattern = cryptoClassPatterns.find(pattern =>
                        method.toLowerCase().includes(pattern.toLowerCase()));

                    if (matchedMethodPattern) {
                        log(`发现可能的加密相关方法: ${className}.${method}`);

                        // 尝试挂钩该方法
                        try {
                            const methodImpl = ObjC.classes[className][method];
                            if (methodImpl && methodImpl.implementation) {
                                Interceptor.attach(methodImpl.implementation, {
                                    onEnter: function(args) {
                                        log(`调用可能的加密相关方法: ${className}.${method}`);

                                        // 记录算法使用
                                        addAlgorithm("Custom-" + className + "." + method, {
                                            type: "自定义实现"
                                        });
                                    }
                                });
                            }
                        } catch (e) {
                            log(`无法挂钩方法 ${className}.${method}: ${e.message}`);
                        }
                    }
                }
            }
        }
    }

    // 入口函数
    function main() {
        log("加密监控脚本已加载");

        // 监控CommonCrypto
        monitorCommonCrypto();

        // 监控Security框架
        monitorSecurityFramework();

        // 监控自定义加密实现
        monitorCustomCrypto();

        // 定期保存数据
        setInterval(saveData, 5000);
    }

    // 启动监控
    main();
})();
