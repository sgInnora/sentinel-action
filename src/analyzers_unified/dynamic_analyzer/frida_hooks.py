"""Frida hook JavaScript templates for dynamic analysis.

Ready-to-use JS snippets for stnel/certus injection into target processes.
"""

HOOK_SSL_PINNING_BYPASS = """
'use strict';

Java.perform(function () {
    // OkHttp3 CertificatePinner.check (multiple overloads)
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function (hostname, peerCertificates) {
            console.log('[+] OkHttp3 CertificatePinner.check bypassed for: ' + hostname);
        };
    } catch (e) {
        console.log('[-] OkHttp3 CertificatePinner not found: ' + e);
    }

    // TrustManager — accept all certificates
    try {
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
            console.log('[+] TrustManagerImpl.verifyChain bypassed for: ' + host);
            return untrustedChain;
        };
    } catch (e) {
        console.log('[-] TrustManagerImpl not found, trying generic: ' + e);
    }

    // Generic X509TrustManager — checkServerTrusted
    try {
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var TrustManager = Java.registerClass({
            name: 'com.sentinel.BypassTrustManager',
            implements: [Java.use('javax.net.ssl.X509TrustManager')],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {
                    console.log('[+] X509TrustManager.checkServerTrusted bypassed');
                },
                getAcceptedIssuers: function () { return []; }
            }
        });
        var ctx = SSLContext.getInstance('TLS');
        ctx.init(null, [TrustManager.$new()], null);
        SSLContext.getInstance.overload('java.lang.String').implementation = function (protocol) {
            console.log('[+] SSLContext.getInstance intercepted, returning patched context');
            return ctx;
        };
    } catch (e) {
        console.log('[-] Generic TrustManager bypass failed: ' + e);
    }
});
"""

HOOK_ROOT_DETECTION_BYPASS = """
'use strict';

Java.perform(function () {
    var BLOCKED_COMMANDS = ['su', 'which su', 'id', 'magisk'];
    var BLOCKED_PATHS = [
        '/system/app/Superuser.apk',
        '/system/xbin/su',
        '/sbin/su',
        '/system/bin/su',
        '/su/bin/su',
        '/data/local/su',
        '/data/local/bin/su',
        '/data/local/xbin/su',
        '/system/app/SuperSU',
        '/system/app/SuperSU.apk',
        '/data/adb/magisk',
    ];

    // Hook Runtime.exec — block 'su' and related commands
    try {
        var Runtime = Java.use('java.lang.Runtime');
        Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
            for (var i = 0; i < BLOCKED_COMMANDS.length; i++) {
                if (cmd.indexOf(BLOCKED_COMMANDS[i]) !== -1) {
                    console.log('[+] Runtime.exec blocked: ' + cmd);
                    throw Java.use('java.io.IOException').$new('Permission denied');
                }
            }
            return this.exec(cmd);
        };
        Runtime.exec.overload('[Ljava.lang.String;').implementation = function (cmdArray) {
            var joined = cmdArray.join(' ');
            for (var i = 0; i < BLOCKED_COMMANDS.length; i++) {
                if (joined.indexOf(BLOCKED_COMMANDS[i]) !== -1) {
                    console.log('[+] Runtime.exec(String[]) blocked: ' + joined);
                    throw Java.use('java.io.IOException').$new('Permission denied');
                }
            }
            return this.exec(cmdArray);
        };
    } catch (e) {
        console.log('[-] Runtime.exec hook failed: ' + e);
    }

    // Hook File.exists — return false for root indicators
    try {
        var File = Java.use('java.io.File');
        File.exists.implementation = function () {
            var path = this.getAbsolutePath();
            for (var i = 0; i < BLOCKED_PATHS.length; i++) {
                if (path === BLOCKED_PATHS[i]) {
                    console.log('[+] File.exists blocked for root path: ' + path);
                    return false;
                }
            }
            return this.exists();
        };
    } catch (e) {
        console.log('[-] File.exists hook failed: ' + e);
    }

    // Hook Build.TAGS — hide 'test-keys'
    try {
        var Build = Java.use('android.os.Build');
        var tags = Build.TAGS.value;
        if (tags && tags.indexOf('test-keys') !== -1) {
            Build.TAGS.value = 'release-keys';
            console.log('[+] Build.TAGS changed from "' + tags + '" to "release-keys"');
        }
    } catch (e) {
        console.log('[-] Build.TAGS hook failed: ' + e);
    }
});
"""

HOOK_CRYPTO_KEY_LOGGER = """
'use strict';

Java.perform(function () {
    // Hook javax.crypto.Cipher.init to log encryption keys
    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');

        function bytesToHex(bytes) {
            var hex = '';
            for (var i = 0; i < bytes.length; i++) {
                var b = (bytes[i] & 0xff).toString(16);
                hex += (b.length === 1 ? '0' : '') + b;
            }
            return hex;
        }

        // Cipher.init(int opmode, Key key)
        Cipher.init.overload('int', 'java.security.Key').implementation = function (opmode, key) {
            var mode = (opmode === 1) ? 'ENCRYPT' : (opmode === 2) ? 'DECRYPT' : 'MODE_' + opmode;
            var algo = this.getAlgorithm();
            console.log('[CRYPTO] Cipher.init: ' + algo + ' | mode=' + mode);
            try {
                var keyBytes = key.getEncoded();
                if (keyBytes) {
                    console.log('[CRYPTO]   key_hex=' + bytesToHex(keyBytes));
                    console.log('[CRYPTO]   key_len=' + keyBytes.length + ' bytes');
                    console.log('[CRYPTO]   key_algo=' + key.getAlgorithm());
                }
            } catch (e) {
                console.log('[CRYPTO]   key extraction failed: ' + e);
            }
            return this.init(opmode, key);
        };

        // Cipher.init(int opmode, Key key, AlgorithmParameterSpec params)
        Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec').implementation = function (opmode, key, params) {
            var mode = (opmode === 1) ? 'ENCRYPT' : (opmode === 2) ? 'DECRYPT' : 'MODE_' + opmode;
            var algo = this.getAlgorithm();
            console.log('[CRYPTO] Cipher.init(+params): ' + algo + ' | mode=' + mode);
            try {
                var keyBytes = key.getEncoded();
                if (keyBytes) {
                    console.log('[CRYPTO]   key_hex=' + bytesToHex(keyBytes));
                    console.log('[CRYPTO]   key_len=' + keyBytes.length + ' bytes');
                }
            } catch (e) {
                console.log('[CRYPTO]   key extraction failed: ' + e);
            }
            try {
                var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
                var ivSpec = Java.cast(params, IvParameterSpec);
                console.log('[CRYPTO]   iv_hex=' + bytesToHex(ivSpec.getIV()));
            } catch (e) {
                // params is not IvParameterSpec, skip
            }
            return this.init(opmode, key, params);
        };

        console.log('[+] Cipher.init hooks installed');
    } catch (e) {
        console.log('[-] Cipher hook failed: ' + e);
    }
});
"""
