"""MASVS 需求定义数据 - 7大类别完整规则库"""

from typing import Any

from .models import MASVSCategory, MASVSLevel, MASVSRequirement


class MASVSRulebaseMixin:
    """MASVS 需求定义 Mixin.

    包含全部7大 MASVS 类别的安全需求定义。
    供 MASVSRulesEngine 继承使用。
    """

    def _add_storage_requirements(self) -> None:
        """添加数据存储和隐私要求"""
        storage_requirements = [
            MASVSRequirement(
                id="storage-1",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="系统凭证存储设施的使用",
                description="当需要存储敏感数据（如凭证、PII、密钥）时，应用程序使用系统凭证存储设施",
                verification_rules=["android_keystore_check", "ios_keychain_check"],
                implementation_notes="""
                Android: 使用Android Keystore系统
                iOS: 使用iOS Keychain Services

                示例代码:
                // Android
                KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");

                // iOS
                SecKeychain APIs
                """,
                references=[
                    "https://developer.android.com/training/articles/keystore",
                    "https://developer.apple.com/documentation/security/keychain_services",
                ],
            ),
            MASVSRequirement(
                id="storage-2",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="私有存储中的敏感数据",
                description="应用程序不应将敏感数据存储在应用程序容器或系统凭证存储设施之外",
                verification_rules=[
                    "android_world_readable",
                    "android_world_writable",
                    "android_read_write_external",
                ],
                implementation_notes="""
                避免使用:
                - MODE_WORLD_READABLE
                - MODE_WORLD_WRITABLE
                - 外部存储（SD卡）存储敏感数据

                推荐使用:
                - Context.MODE_PRIVATE
                - 加密的SharedPreferences
                - Internal Storage
                """,
                references=[
                    "https://developer.android.com/training/data-storage",
                    "https://developer.apple.com/documentation/foundation/filemanager",
                ],
            ),
            MASVSRequirement(
                id="storage-3",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="日志中的敏感数据",
                description="应用程序不应将敏感数据写入日志",
                verification_rules=["android_logging"],
                implementation_notes="""
                生产环境必须:
                - 禁用调试日志
                - 使用ProGuard/R8移除日志调用
                - 实施日志过滤机制

                示例配置:
                -assumenosideeffects class android.util.Log {
                    public static *** d(...);
                    public static *** v(...);
                }
                """,
                references=["https://developer.android.com/studio/build/shrink-code#strip-logging"],
            ),
            MASVSRequirement(
                id="storage-7",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="防止UI泄露敏感数据",
                description="不应通过用户界面暴露敏感数据，如密码或PIN码，除非明确要求（如密码输入）",
                verification_rules=["android_hiddenui"],
                implementation_notes="""
                安全措施:
                - 密码字段使用 android:inputType="textPassword"
                - 避免在TextView中显示敏感信息
                - 使用View.GONE而非View.INVISIBLE隐藏敏感视图
                - 实施适当的UI遮罩
                """,
            ),
            MASVSRequirement(
                id="storage-9",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="防止屏幕截图",
                description="应用程序在后台时应从应用程序视图中删除敏感数据",
                verification_rules=["android_prevent_screenshot"],
                implementation_notes="""
                实现方法:
                getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                                   WindowManager.LayoutParams.FLAG_SECURE);

                最佳实践:
                - 在onPause()时清除敏感UI元素
                - 使用FLAG_SECURE防止截屏
                - 实施自定义的应用切换界面
                """,
            ),
            MASVSRequirement(
                id="storage-10",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="内存中的敏感数据",
                description="应用程序不会将敏感数据保留在内存中超过必要的时间，并在使用后明确清除内存",
                verification_rules=["android_clipboard_copy"],
                implementation_notes="""
                内存安全实践:
                - 使用char[]而非String存储密码
                - 使用后立即清零敏感数组
                - 避免将敏感数据复制到剪贴板
                - 实施内存清理机制

                示例:
                char[] password = getPassword();
                // 使用密码
                Arrays.fill(password, ' ');
                """,
            ),
            MASVSRequirement(
                id="storage-14",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="加密存储敏感数据",
                description="应用程序在本地存储敏感数据时应进行加密",
                verification_rules=["android_hardcoded", "android_write_app_dir"],
                implementation_notes="""
                加密存储方案:
                - Android: EncryptedSharedPreferences
                - iOS: Keychain with encryption
                - 使用AES-256-GCM加密算法
                - 密钥派生使用PBKDF2

                示例:
                MasterKey masterKey = new MasterKey.Builder(context)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build();

                SharedPreferences sharedPreferences = EncryptedSharedPreferences.create(
                    context,
                    "secret_shared_prefs",
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                );
                """,
            ),
            # === MASVS 2.1 新增要求 ===
            MASVSRequirement(
                id="storage-4",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="第三方共享敏感数据",
                description="除非是架构必需且用户已知晓，否则不应与第三方共享敏感数据",
                verification_rules=["android_third_party_sdk", "android_analytics_sdk"],
                implementation_notes="""
                第三方数据共享检查:
                - 审计所有第三方SDK的数据收集行为
                - 实施数据最小化原则
                - 确保用户同意机制
                - 验证隐私政策覆盖所有共享

                检测方法:
                1. 扫描第三方分析SDK（Firebase Analytics, Mixpanel等）
                2. 检查广告SDK数据收集
                3. 验证社交SDK数据共享
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-4/"],
            ),
            MASVSRequirement(
                id="storage-5",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="键盘缓存禁用",
                description="敏感数据输入时应禁用键盘缓存",
                verification_rules=["android_keyboard_cache", "android_autocomplete"],
                implementation_notes="""
                键盘缓存禁用方法:

                Android:
                editText.setInputType(InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
                editText.setInputType(InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);

                或在XML中:
                android:inputType="textNoSuggestions|textVisiblePassword"

                iOS:
                textField.autocorrectionType = .no
                textField.autocapitalizationType = .none
                textField.spellCheckingType = .no
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-5/"],
            ),
            MASVSRequirement(
                id="storage-6",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="剪贴板敏感数据保护",
                description="敏感数据不应通过剪贴板暴露",
                verification_rules=["android_clipboard_copy", "android_clipboard_sensitive"],
                implementation_notes="""
                剪贴板保护策略:

                Android API 33+:
                ClipData clip = ClipData.newPlainText("sensitive", data);
                clip.getDescription().setExtras(new PersistableBundle());
                ((ClipboardManager)getSystemService(CLIPBOARD_SERVICE))
                    .setPrimaryClip(clip);

                自动清除:
                Handler handler = new Handler();
                handler.postDelayed(() -> {
                    ClipboardManager clipboard = (ClipboardManager)
                        getSystemService(CLIPBOARD_SERVICE);
                    clipboard.clearPrimaryClip();
                }, 60000); // 60秒后清除
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-6/"],
            ),
            MASVSRequirement(
                id="storage-8",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="备份中的敏感数据保护",
                description="敏感数据不应包含在备份中，或应加密存储",
                verification_rules=["android_backup_flag", "android_backup_rules"],
                implementation_notes="""
                备份保护配置:

                AndroidManifest.xml:
                <application android:allowBackup="false">

                或使用备份规则:
                <application android:fullBackupContent="@xml/backup_rules">

                backup_rules.xml:
                <full-backup-content>
                    <exclude domain="sharedpref" path="sensitive_prefs.xml"/>
                    <exclude domain="database" path="sensitive.db"/>
                    <exclude domain="file" path="secret_files/"/>
                </full-backup-content>
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-8/"],
            ),
            MASVSRequirement(
                id="storage-11",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="个人身份信息(PII)最小化",
                description="应用应最小化处理的个人身份信息量",
                verification_rules=["android_pii_collection", "android_pii_storage"],
                implementation_notes="""
                PII最小化原则:

                1. 数据收集审计:
                   - 识别所有收集的PII类型
                   - 评估每项数据的必要性
                   - 移除非必要数据收集

                2. 实施策略:
                   - 使用匿名ID代替真实身份
                   - 实施数据脱敏
                   - 限制数据保留期限

                3. 检测方法:
                   - 扫描敏感数据模式（邮箱、电话、身份证等）
                   - 审计数据存储位置
                   - 验证传输数据内容
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-11/"],
            ),
            MASVSRequirement(
                id="storage-12",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="用户通知数据处理",
                description="应用应在收集和处理用户数据前通知用户",
                verification_rules=["android_privacy_policy", "android_consent_dialog"],
                implementation_notes="""
                用户通知实施:

                1. 首次启动时显示隐私政策
                2. 获取明确的用户同意
                3. 提供数据使用说明
                4. 允许用户撤回同意

                示例代码:
                if (!hasUserConsent()) {
                    showConsentDialog(new ConsentCallback() {
                        @Override
                        public void onConsent(boolean granted) {
                            saveConsentStatus(granted);
                            if (granted) {
                                startDataCollection();
                            }
                        }
                    });
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-12/"],
            ),
            MASVSRequirement(
                id="storage-13",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="用户请求删除个人数据",
                description="应用应支持用户请求删除其个人数据",
                verification_rules=["android_data_deletion", "android_account_deletion"],
                implementation_notes="""
                数据删除功能实施:

                1. 提供账户删除入口
                2. 实施完整数据清理:
                   - 本地数据库记录
                   - 缓存文件
                   - SharedPreferences
                   - 服务器端数据

                示例代码:
                public void deleteUserData(String userId) {
                    // 删除本地数据
                    database.deleteUserRecords(userId);
                    sharedPrefs.edit().clear().apply();
                    clearCache();

                    // 请求服务器删除
                    apiClient.deleteUserAccount(userId);
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-13/"],
            ),
            MASVSRequirement(
                id="storage-15",
                category=MASVSCategory.STORAGE,
                level=[MASVSLevel.L2],
                title="收集的数据类型披露",
                description="应用应向用户披露收集的数据类型和使用方式",
                verification_rules=["android_data_safety", "android_privacy_manifest"],
                implementation_notes="""
                数据披露实施:

                1. Play Store Data Safety表单
                2. App内隐私说明
                3. 数据收集清单:
                   - 收集的数据类型
                   - 收集目的
                   - 是否与第三方共享
                   - 数据加密状态
                   - 用户删除选项

                iOS隐私清单(Privacy Manifest):
                {
                    "NSPrivacyTracking": false,
                    "NSPrivacyCollectedDataTypes": [
                        {
                            "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeName",
                            "NSPrivacyCollectedDataTypeLinked": true,
                            "NSPrivacyCollectedDataTypeTracking": false,
                            "NSPrivacyCollectedDataTypePurposes": ["NSPrivacyCollectedDataTypePurposeAppFunctionality"]
                        }
                    ]
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-15/"],
            ),
        ]

        for req in storage_requirements:
            self.requirements[req.id] = req

    def _add_crypto_requirements(self) -> None:
        """添加密码学要求"""
        crypto_requirements = [
            MASVSRequirement(
                id="crypto-1",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="无需硬编码密钥的加密",
                description="应用程序不依赖使用硬编码密钥的对称密码学作为唯一的加密方法",
                verification_rules=[
                    "android_hardcoded",
                    "android_sql_cipher",
                    "android_sql_cipher_aes256",
                    "android_db_encryption",
                ],
                implementation_notes="""
                密钥管理最佳实践:
                - 使用Android Keystore生成和存储密钥
                - 使用密钥派生函数（KDF）
                - 实施密钥轮换机制
                - 避免在代码中硬编码密钥

                示例:
                KeyGenerator keyGenerator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                KeyGenParameterSpec keyGenParameterSpec = new KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build();
                keyGenerator.init(keyGenParameterSpec);
                SecretKey secretKey = keyGenerator.generateKey();
                """,
            ),
            MASVSRequirement(
                id="crypto-2",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="安全的加密算法",
                description="应用程序使用经过验证的密码学基元实现",
                verification_rules=["android_aes_ecb", "android_aws_ecb_default"],
                implementation_notes="""
                推荐的加密配置:
                - 对称加密: AES-256-GCM
                - 密钥交换: ECDH with P-256
                - 签名: ECDSA with P-256
                - 哈希: SHA-256或更高

                避免使用:
                - ECB模式
                - DES, 3DES
                - RC4
                - MD5作为加密哈希

                示例:
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                """,
            ),
            MASVSRequirement(
                id="crypto-3",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="正确的加密参数",
                description="应用程序使用适合特定用例的密码学基元，并配置了符合行业最佳实践的参数",
                verification_rules=["android_rsa_no_oaep", "android_weak_iv", "cbc_padding_oracle"],
                implementation_notes="""
                加密参数要求:
                - RSA: 使用OAEP填充，最小2048位密钥
                - AES: 使用随机IV，GCM或CBC模式
                - PBKDF2: 最少10000次迭代
                - 避免可预测的IV
                - 避免CBC填充预言攻击

                示例:
                // RSA with OAEP
                Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");

                // 随机IV生成
                byte[] iv = new byte[16];
                SecureRandom.getInstanceStrong().nextBytes(iv);
                """,
            ),
            MASVSRequirement(
                id="crypto-4",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="避免弱加密算法",
                description="应用程序不使用已被广泛认为不安全的密码学协议或算法",
                verification_rules=[
                    "android_weak_hash",
                    "android_weak_ciphers",
                    "android_md5",
                    "android_sha1",
                ],
                implementation_notes="""
                禁用的算法:
                - DES, 3DES (使用AES替代)
                - RC2, RC4 (使用AES替代)
                - MD4, MD5 (使用SHA-256替代)
                - SHA1 (使用SHA-256替代)
                - Blowfish (使用AES替代)

                安全替代:
                - 对称加密: AES-256
                - 哈希: SHA-256, SHA-3
                - MAC: HMAC-SHA256
                - KDF: PBKDF2, Argon2
                """,
            ),
            MASVSRequirement(
                id="crypto-6",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="安全的随机数生成",
                description="所有随机值都使用足够安全的随机数生成器生成",
                verification_rules=["android_insecure_random"],
                implementation_notes="""
                安全随机数生成:
                - 使用 SecureRandom 而非 Random
                - Android: SecureRandom.getInstanceStrong()
                - iOS: SecRandomCopyBytes()

                示例:
                // 不安全
                Random random = new Random();

                // 安全
                SecureRandom secureRandom = SecureRandom.getInstanceStrong();
                byte[] randomBytes = new byte[32];
                secureRandom.nextBytes(randomBytes);
                """,
            ),
            # === MASVS 2.1 CRYPTO 新增要求 ===
            MASVSRequirement(
                id="crypto-5",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="密钥安全存储",
                description="加密密钥应使用安全的硬件支持存储",
                verification_rules=["android_keystore_hardware", "android_strongbox"],
                implementation_notes="""
                硬件支持密钥存储:

                Android:
                KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setIsStrongBoxBacked(true)  // StrongBox支持
                    .setUserAuthenticationRequired(true)
                    .build();

                iOS:
                let query: [String: Any] = [
                    kSecClass as String: kSecClassKey,
                    kSecAttrKeyClass as String: kSecAttrKeyClassSymmetric,
                    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
                ]
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-5/"],
            ),
            MASVSRequirement(
                id="crypto-7",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L2],
                title="密钥派生函数",
                description="使用强密钥派生函数从密码生成密钥",
                verification_rules=["android_pbkdf2", "android_weak_kdf", "android_argon2"],
                implementation_notes="""
                强密钥派生函数:

                PBKDF2 (最低10000迭代):
                SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 100000, 256);
                SecretKey key = factory.generateSecret(spec);

                Argon2 (推荐):
                Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withSalt(salt)
                    .withParallelism(4)
                    .withMemoryAsKB(65536)
                    .withIterations(3)
                    .build();

                避免使用:
                - 单次SHA/MD5哈希
                - 低迭代次数PBKDF2
                - 弱盐值或无盐
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-7/"],
            ),
            MASVSRequirement(
                id="crypto-8",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L2],
                title="密钥生命周期管理",
                description="实施适当的密钥生命周期管理",
                verification_rules=["android_key_rotation", "android_key_expiry"],
                implementation_notes="""
                密钥生命周期管理:

                1. 密钥生成:
                   - 使用安全的随机数生成器
                   - 适当的密钥长度（AES-256）

                2. 密钥存储:
                   - Android Keystore或iOS Keychain
                   - 硬件支持存储（如可用）

                3. 密钥轮换:
                   - 定期更换加密密钥
                   - 保持向后兼容性
                   - 记录密钥版本

                4. 密钥销毁:
                   - 安全擦除内存中的密钥
                   - 删除过期密钥

                示例:
                KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
                keyStore.deleteEntry(KEY_ALIAS);  // 删除旧密钥
                generateNewKey(KEY_ALIAS);        // 生成新密钥
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-8/"],
            ),
            MASVSRequirement(
                id="crypto-9",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="避免自定义加密",
                description="不应使用自定义加密算法或实现",
                verification_rules=["android_custom_crypto", "android_homemade_cipher"],
                implementation_notes="""
                加密实现原则:

                使用标准库:
                - javax.crypto (Android)
                - CommonCrypto (iOS)
                - BouncyCastle
                - Tink (Google)

                避免:
                - 自定义加密算法
                - XOR "加密"
                - Base64 "加密"
                - 简单替换密码
                - 自实现的AES等标准算法

                推荐:
                // 使用Tink库
                Aead aead = AeadFactory.getPrimitive(keysetHandle);
                byte[] ciphertext = aead.encrypt(plaintext, associatedData);
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-9/"],
            ),
            MASVSRequirement(
                id="crypto-10",
                category=MASVSCategory.CRYPTO,
                level=[MASVSLevel.L2],
                title="密码学错误处理",
                description="密码学操作应正确处理错误情况",
                verification_rules=["android_crypto_exception", "android_crypto_error_handling"],
                implementation_notes="""
                密码学错误处理:

                1. 不泄露敏感信息:
                try {
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.DECRYPT_MODE, key, ivSpec);
                    return cipher.doFinal(ciphertext);
                } catch (GeneralSecurityException e) {
                    // 通用错误消息，不泄露具体原因
                    throw new DecryptionException("Decryption failed");
                }

                2. 避免时序攻击:
                - 使用常量时间比较
                - MessageDigest.isEqual()

                3. 安全清理:
                try {
                    // 加密操作
                } finally {
                    Arrays.fill(keyBytes, (byte) 0);
                    Arrays.fill(plaintext, (byte) 0);
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-10/"],
            ),
        ]

        for req in crypto_requirements:
            self.requirements[req.id] = req

    def _add_auth_requirements(self) -> None:
        """添加身份验证和会话管理要求"""
        auth_requirements = [
            MASVSRequirement(
                id="auth-1",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="远程服务身份验证",
                description="如果应用程序提供用户访问远程服务，则在远程端点执行某种形式的身份验证，如用户名/密码认证",
                verification_rules=[],
                implementation_notes="""
                身份验证要求:
                - 使用HTTPS传输凭证
                - 实施强密码策略
                - 支持多因素认证(MFA)
                - 使用OAuth 2.0/OpenID Connect

                示例流程:
                1. 用户输入凭证
                2. 通过HTTPS发送到服务器
                3. 服务器验证并返回令牌
                4. 客户端安全存储令牌
                """,
            ),
            MASVSRequirement(
                id="auth-2",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="会话管理",
                description="远程端点使用随机生成的会话标识符来验证客户端请求，而不发送用户的凭据",
                verification_rules=[],
                implementation_notes="""
                会话管理最佳实践:
                - 使用安全的随机会话ID（至少128位）
                - 服务器端会话存储
                - 会话超时机制
                - 防止会话固定攻击

                示例:
                // 生成安全的会话ID
                String sessionId = UUID.randomUUID().toString();

                // 设置会话超时
                session.setMaxInactiveInterval(30 * 60); // 30分钟
                """,
            ),
            MASVSRequirement(
                id="auth-3",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="会话终止",
                description="当用户注销时，远程端点终止现有会话",
                verification_rules=[],
                implementation_notes="""
                会话终止实施:
                - 服务器端会话失效
                - 清除客户端令牌
                - 撤销刷新令牌
                - 清理本地缓存数据

                示例:
                // 客户端
                SharedPreferences.Editor editor = prefs.edit();
                editor.remove("auth_token");
                editor.remove("refresh_token");
                editor.apply();

                // 服务器端
                session.invalidate();
                """,
            ),
            MASVSRequirement(
                id="auth-4",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="密码策略",
                description="远程端点实施密码策略",
                verification_rules=[],
                implementation_notes="""
                密码策略要求:
                - 最小长度: 8个字符
                - 复杂性: 大小写字母+数字+特殊字符
                - 密码历史: 防止重复使用最近5个密码
                - 账户锁定: 5次失败尝试后锁定
                - 密码过期: 90天更换

                实施建议:
                - 使用密码强度计
                - 提供密码生成器
                - 支持密码管理器
                """,
            ),
            MASVSRequirement(
                id="auth-8",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L2],
                title="生物识别认证",
                description="生物识别认证（如果有）不是唯一的认证因素，而是与第二个因素结合使用",
                verification_rules=[],
                implementation_notes="""
                生物识别集成:
                - Android: BiometricPrompt API
                - iOS: LocalAuthentication framework
                - 必须结合PIN/密码作为后备
                - 不存储生物识别数据

                示例:
                BiometricPrompt.PromptInfo promptInfo = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle("生物识别认证")
                    .setSubtitle("使用指纹或面部识别登录")
                    .setNegativeButtonText("使用密码")
                    .build();
                """,
            ),
            # === MASVS 2.1 AUTH 新增要求 ===
            MASVSRequirement(
                id="auth-5",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L2],
                title="会话超时",
                description="应用应在一段时间不活动后使会话失效",
                verification_rules=["android_session_timeout", "android_inactivity_logout"],
                implementation_notes="""
                会话超时实施:

                1. 后端会话超时:
                   - JWT令牌有效期限制
                   - 刷新令牌轮换

                2. 前端超时检测:
                class SessionManager {
                    private static final long TIMEOUT_MS = 15 * 60 * 1000; // 15分钟
                    private long lastActivityTime;

                    public void onUserActivity() {
                        lastActivityTime = System.currentTimeMillis();
                    }

                    public boolean isSessionValid() {
                        return (System.currentTimeMillis() - lastActivityTime) < TIMEOUT_MS;
                    }
                }

                3. 自动注销:
                @Override
                protected void onPause() {
                    super.onPause();
                    scheduleSessionTimeout();
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-AUTH-5/"],
            ),
            MASVSRequirement(
                id="auth-6",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L2],
                title="登录尝试限制",
                description="应限制失败的登录尝试次数",
                verification_rules=["android_login_attempts", "android_brute_force"],
                implementation_notes="""
                登录限制策略:

                1. 客户端限制:
                private int failedAttempts = 0;
                private static final int MAX_ATTEMPTS = 5;
                private static final long LOCKOUT_DURATION = 30 * 60 * 1000; // 30分钟

                public boolean canAttemptLogin() {
                    if (failedAttempts >= MAX_ATTEMPTS) {
                        if (System.currentTimeMillis() - lastFailedTime < LOCKOUT_DURATION) {
                            return false;
                        }
                        failedAttempts = 0;
                    }
                    return true;
                }

                2. 服务器端限制:
                   - 实施速率限制
                   - 账户锁定机制
                   - CAPTCHA验证

                3. 渐进式延迟:
                   - 第1-3次：无延迟
                   - 第4-5次：5秒延迟
                   - 第6次及以上：30分钟锁定
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-AUTH-6/"],
            ),
            MASVSRequirement(
                id="auth-7",
                category=MASVSCategory.AUTH,
                level=[MASVSLevel.L2],
                title="设备绑定",
                description="敏感交易应要求额外的认证或设备绑定",
                verification_rules=["android_device_binding", "android_device_fingerprint"],
                implementation_notes="""
                设备绑定实施:

                1. 设备指纹生成:
                String deviceId = Settings.Secure.getString(
                    getContentResolver(), Settings.Secure.ANDROID_ID);
                String fingerprint = Build.FINGERPRINT;

                // 组合多个设备特征
                String deviceFingerprint = generateHash(
                    deviceId + fingerprint + Build.SERIAL);

                2. 服务器端验证:
                   - 存储已绑定设备列表
                   - 新设备需要额外验证（OTP）
                   - 异常设备触发安全警报

                3. 敏感交易保护:
                public void performSensitiveTransaction(Transaction tx) {
                    if (!isDeviceTrusted()) {
                        requestAdditionalAuth();
                        return;
                    }
                    if (!verifyBiometric()) {
                        return;
                    }
                    processTransaction(tx);
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-AUTH-7/"],
            ),
        ]

        for req in auth_requirements:
            self.requirements[req.id] = req

    def _add_network_requirements(self) -> None:
        """添加网络通信要求"""
        network_requirements = [
            MASVSRequirement(
                id="network-1",
                category=MASVSCategory.NETWORK,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="网络数据加密",
                description="应用程序使用TLS在网络上加密所有数据",
                verification_rules=[],
                implementation_notes="""
                TLS配置要求:
                - 最低TLS 1.2，推荐TLS 1.3
                - 禁用SSLv2, SSLv3, TLS 1.0, TLS 1.1
                - 使用强加密套件
                - 验证证书链

                Android网络安全配置:
                <?xml version="1.0" encoding="utf-8"?>
                <network-security-config>
                    <domain-config cleartextTrafficPermitted="false">
                        <domain includeSubdomains="true">example.com</domain>
                        <pin-set expiration="2025-01-01">
                            <pin digest="SHA-256">base64==</pin>
                        </pin-set>
                    </domain-config>
                </network-security-config>
                """,
            ),
            MASVSRequirement(
                id="network-2",
                category=MASVSCategory.NETWORK,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="TLS设置符合最佳实践",
                description="TLS设置符合当前的最佳实践，或尽可能接近，如果移动操作系统不支持推荐的标准",
                verification_rules=[],
                implementation_notes="""
                TLS最佳实践:
                - 密码套件优先级:
                  1. TLS_AES_256_GCM_SHA384
                  2. TLS_CHACHA20_POLY1305_SHA256
                  3. TLS_AES_128_GCM_SHA256

                - 禁用弱密码套件:
                  - RC4
                  - DES
                  - MD5
                  - Export级密码

                - 实施HSTS
                - 使用OCSP装订
                """,
            ),
            MASVSRequirement(
                id="network-3",
                category=MASVSCategory.NETWORK,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="证书验证",
                description="应用程序在建立安全通道时验证远程端点的X.509证书，只接受由可信CA签名的证书",
                verification_rules=["android_insecure_ssl", "android_webview_ignore_ssl"],
                implementation_notes="""
                证书验证实施:
                - 验证证书链完整性
                - 检查证书有效期
                - 验证主机名匹配
                - 实施证书透明度(CT)检查

                示例:
                // 自定义TrustManager
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
                tmf.init((KeyStore) null);

                // 获取默认的TrustManager
                X509TrustManager defaultTm = null;
                for (TrustManager tm : tmf.getTrustManagers()) {
                    if (tm instanceof X509TrustManager) {
                        defaultTm = (X509TrustManager) tm;
                        break;
                    }
                }
                """,
            ),
            MASVSRequirement(
                id="network-4",
                category=MASVSCategory.NETWORK,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="证书固定",
                description="应用程序使用自己的证书存储，或固定端点证书或公钥",
                verification_rules=["android_ssl_pinning", "android_certificate_transparency"],
                implementation_notes="""
                证书固定实施:

                1. OkHttp实现:
                CertificatePinner certificatePinner = new CertificatePinner.Builder()
                    .add("example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                    .build();

                OkHttpClient client = new OkHttpClient.Builder()
                    .certificatePinner(certificatePinner)
                    .build();

                2. Android Network Security Config:
                <pin-set expiration="2025-01-01">
                    <pin digest="SHA-256">base64==</pin>
                    <pin digest="SHA-256">base64==</pin>
                </pin-set>

                3. 备份pin和更新机制
                """,
            ),
            # === MASVS 2.1 NETWORK 新增要求 ===
            MASVSRequirement(
                id="network-5",
                category=MASVSCategory.NETWORK,
                level=[MASVSLevel.L2],
                title="证书透明度验证",
                description="应用应验证证书透明度(CT)日志，确保证书未被恶意签发",
                verification_rules=["android_certificate_transparency", "android_ct_verification"],
                implementation_notes="""
                证书透明度(Certificate Transparency)验证:

                1. 为什么需要CT:
                   - 检测恶意签发的证书
                   - 增加CA的可问责性
                   - 提供证书审计能力

                2. Android实现:
                // 使用Conscrypt启用CT
                Conscrypt.setDefaultHostnameVerifier(new ConscryptHostnameVerifier() {
                    @Override
                    public boolean verify(String hostname, SSLSession session) {
                        // 验证CT SCT (Signed Certificate Timestamp)
                        return Conscrypt.checkCertificateTransparency(session);
                    }
                });

                3. 使用OkHttp实现:
                OkHttpClient client = new OkHttpClient.Builder()
                    .addInterceptor(new CertificateTransparencyInterceptor.Builder()
                        .setCtLogListUrl("https://www.gstatic.com/ct/log_list/v3/")
                        .build())
                    .build();

                4. Chrome CT策略遵循:
                   - 需要2-3个来自不同日志运营商的SCT
                   - SCT必须来自合格的CT日志
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-5/",
                    "https://developer.android.com/training/articles/security-config#CertificateTransparency",
                ],
            ),
            MASVSRequirement(
                id="network-6",
                category=MASVSCategory.NETWORK,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="安全DNS解析",
                description="应用应使用安全的DNS解析方式，防止DNS劫持和投毒攻击",
                verification_rules=["android_dns_cleartext", "android_doh_dot"],
                implementation_notes="""
                安全DNS实施方案:

                1. DNS over HTTPS (DoH):
                // 使用OkHttp的DNS over HTTPS
                OkHttpClient client = new OkHttpClient.Builder()
                    .dns(new DnsOverHttps.Builder()
                        .client(bootstrapClient)
                        .url(HttpUrl.get("https://cloudflare-dns.com/dns-query"))
                        .build())
                    .build();

                2. DNS over TLS (DoT):
                // Android 9+ 私有DNS设置
                <network-security-config>
                    <domain-config>
                        <domain includeSubdomains="true">example.com</domain>
                        <private-dns>
                            <provider>dns.google</provider>
                        </private-dns>
                    </domain-config>
                </network-security-config>

                3. 推荐的公共DNS提供商:
                   - Cloudflare: 1.1.1.1 / 1.0.0.1
                   - Google: 8.8.8.8 / 8.8.4.4
                   - Quad9: 9.9.9.9

                4. 验证DNS响应:
                   - 实施DNSSEC验证
                   - 检测DNS响应异常
                   - 记录DNS查询失败

                5. 防止DNS泄漏:
                   - VPN场景下确保所有DNS走隧道
                   - 禁用多宿主DNS回退
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-6/",
                    "https://developers.cloudflare.com/1.1.1.1/encryption/",
                ],
            ),
        ]

        for req in network_requirements:
            self.requirements[req.id] = req

    def _add_platform_requirements(self) -> None:
        """添加平台交互要求"""
        platform_requirements = [
            MASVSRequirement(
                id="platform-2",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="输入验证",
                description="来自外部源和用户的所有输入都经过验证，并在必要时进行清理",
                verification_rules=["android_sql_raw_query"],
                implementation_notes="""
                输入验证策略:
                - 白名单验证优于黑名单
                - 参数化查询防止SQL注入
                - 正则表达式验证格式
                - HTML编码防止XSS
                - 路径规范化防止目录遍历

                示例:
                // SQL参数化查询
                String sql = "SELECT * FROM users WHERE id = ?";
                Cursor cursor = db.rawQuery(sql, new String[]{userId});

                // 输入验证
                Pattern pattern = Pattern.compile("^[a-zA-Z0-9]+$");
                if (!pattern.matcher(input).matches()) {
                    throw new IllegalArgumentException("Invalid input");
                }
                """,
            ),
            MASVSRequirement(
                id="platform-4",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L2],
                title="剪贴板数据保护",
                description="应用程序防止敏感数据通过IPC机制暴露",
                verification_rules=["android_clipboard_copy", "android_clipboard_listen"],
                implementation_notes="""
                剪贴板安全:
                - 避免复制敏感数据到剪贴板
                - 定期清理剪贴板内容
                - 监控剪贴板访问
                - 实施剪贴板数据过期

                示例:
                // 清理剪贴板
                ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                ClipData clip = ClipData.newPlainText("", "");
                clipboard.setPrimaryClip(clip);
                """,
            ),
            MASVSRequirement(
                id="platform-6",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="WebView安全配置",
                description="WebView配置为只允许所需的最小协议处理程序集",
                verification_rules=["android_webview_external", "android_webview"],
                implementation_notes="""
                WebView安全配置:
                webView.getSettings().setJavaScriptEnabled(false); // 除非必需
                webView.getSettings().setAllowFileAccess(false);
                webView.getSettings().setAllowFileAccessFromFileURLs(false);
                webView.getSettings().setAllowUniversalAccessFromFileURLs(false);
                webView.getSettings().setAllowContentAccess(false);

                // 只允许HTTPS
                webView.setWebViewClient(new WebViewClient() {
                    @Override
                    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                        handler.cancel(); // 拒绝不安全的证书
                    }
                });
                """,
            ),
            MASVSRequirement(
                id="platform-7",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="WebView中的JavaScript安全",
                description="如果应用程序的原生方法暴露给WebView，请验证WebView只呈现应用程序包中包含的JavaScript",
                verification_rules=["android_webview", "android_webview_allow_file_from_url"],
                implementation_notes="""
                JavaScript接口安全:
                - 限制JavaScript接口的方法
                - 验证调用来源
                - 使用@JavascriptInterface注解
                - 避免暴露敏感功能

                示例:
                class SafeJavaScriptInterface {
                    @JavascriptInterface
                    public String getData() {
                        // 验证调用来源
                        if (!isFromTrustedSource()) {
                            return null;
                        }
                        return safeData;
                    }
                }

                webView.addJavascriptInterface(new SafeJavaScriptInterface(), "Android");
                """,
            ),
            MASVSRequirement(
                id="platform-8",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L2],
                title="对象反序列化安全",
                description="对象反序列化（如果有）使用安全的序列化API实现",
                verification_rules=["android_jackson_deserialize"],
                implementation_notes="""
                安全反序列化:
                - 避免Java原生序列化
                - 使用JSON而非二进制格式
                - 白名单允许的类
                - 验证反序列化数据

                Jackson安全配置:
                ObjectMapper mapper = new ObjectMapper();
                // 禁用默认类型
                mapper.disableDefaultTyping();
                // 只允许特定类
                mapper.setVisibility(PropertyAccessor.ALL, JsonAutoDetect.Visibility.NONE);
                mapper.setVisibility(PropertyAccessor.FIELD, JsonAutoDetect.Visibility.ANY);
                """,
            ),
            MASVSRequirement(
                id="platform-9",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L2],
                title="防止UI覆盖攻击",
                description="应用程序防止使用视图覆盖攻击",
                verification_rules=["android_tapjacking"],
                implementation_notes="""
                防覆盖攻击措施:
                // 设置视图防覆盖
                view.setFilterTouchesWhenObscured(true);

                // 检测覆盖
                if ((event.getFlags() & MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) {
                    // 视图被覆盖，拒绝操作
                    return true;
                }

                // 敏感操作前验证
                if (isObscured()) {
                    showWarning("检测到屏幕覆盖");
                    return;
                }
                """,
            ),
            # === MASVS 2.1 PLATFORM 新增要求 ===
            MASVSRequirement(
                id="platform-1",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="权限最小化",
                description="应用仅请求必要的最小权限集，且在运行时才请求权限",
                verification_rules=["android_dangerous_permission", "android_permission_runtime"],
                implementation_notes="""
                权限最小化原则:

                1. 危险权限运行时请求:
                if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                        != PackageManager.PERMISSION_GRANTED) {
                    ActivityCompat.requestPermissions(this,
                        new String[]{Manifest.permission.CAMERA},
                        PERMISSION_REQUEST_CODE);
                }

                2. 权限分组管理:
                   - CALENDAR: READ_CALENDAR, WRITE_CALENDAR
                   - CAMERA: CAMERA
                   - CONTACTS: READ_CONTACTS, WRITE_CONTACTS
                   - LOCATION: ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION
                   - STORAGE: READ_EXTERNAL_STORAGE, WRITE_EXTERNAL_STORAGE

                3. 权限说明最佳实践:
                   - 解释为什么需要此权限
                   - 在请求前显示权限用途
                   - 处理权限拒绝的优雅降级

                4. 检查清单:
                   - 移除未使用的权限声明
                   - 避免使用危险权限组合
                   - 定期审计权限使用
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/",
                    "https://developer.android.com/guide/topics/permissions/overview",
                ],
            ),
            MASVSRequirement(
                id="platform-3",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="导出组件保护",
                description="应用仅导出必需的组件，且导出组件有适当的权限保护",
                verification_rules=[
                    "android_exported_component",
                    "android_broadcast_receiver",
                    "android_intent_filter",
                ],
                implementation_notes="""
                导出组件安全:

                1. 显式设置android:exported属性:
                <activity
                    android:name=".SensitiveActivity"
                    android:exported="false"/>

                <service
                    android:name=".InternalService"
                    android:exported="false"/>

                <receiver
                    android:name=".SystemReceiver"
                    android:exported="true"
                    android:permission="android.permission.SEND_SMS">
                    <intent-filter>
                        <action android:name="android.intent.action.BOOT_COMPLETED"/>
                    </intent-filter>
                </receiver>

                2. 使用自定义权限保护:
                <permission
                    android:name="com.app.INTERNAL_PERMISSION"
                    android:protectionLevel="signature"/>

                <activity
                    android:name=".ProtectedActivity"
                    android:exported="true"
                    android:permission="com.app.INTERNAL_PERMISSION"/>

                3. 验证调用者:
                int callingUid = Binder.getCallingUid();
                String callingPackage = getPackageManager().getNameForUid(callingUid);
                if (!isAllowedCaller(callingPackage)) {
                    throw new SecurityException("Unauthorized caller");
                }
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-3/"],
            ),
            MASVSRequirement(
                id="platform-5",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L2],
                title="深度链接安全",
                description="应用正确验证深度链接，防止通过URL方案进行攻击",
                verification_rules=[
                    "android_deep_link",
                    "android_app_link",
                    "android_intent_scheme",
                ],
                implementation_notes="""
                深度链接安全验证:

                1. 使用App Links替代自定义URL方案:
                <intent-filter android:autoVerify="true">
                    <action android:name="android.intent.action.VIEW"/>
                    <category android:name="android.intent.category.DEFAULT"/>
                    <category android:name="android.intent.category.BROWSABLE"/>
                    <data android:scheme="https"
                          android:host="example.com"
                          android:pathPrefix="/app"/>
                </intent-filter>

                2. 验证深度链接参数:
                Uri data = getIntent().getData();
                if (data != null) {
                    String path = data.getPath();
                    // 白名单验证路径
                    if (!isAllowedPath(path)) {
                        finish();
                        return;
                    }
                    // 清理和验证参数
                    String param = sanitize(data.getQueryParameter("id"));
                }

                3. 防止开放重定向:
                   - 只允许重定向到白名单域名
                   - 验证重定向URL格式
                   - 禁止JavaScript URL方案

                4. Digital Asset Links配置:
                   - 配置/.well-known/assetlinks.json
                   - 确保域名所有权验证
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-5/",
                    "https://developer.android.com/training/app-links/verify-android-applinks",
                ],
            ),
            MASVSRequirement(
                id="platform-10",
                category=MASVSCategory.PLATFORM,
                level=[MASVSLevel.L2],
                title="安全的IPC机制",
                description="应用使用安全的进程间通信机制，防止敏感数据泄露",
                verification_rules=[
                    "android_content_provider",
                    "android_binder_ipc",
                    "android_messenger_ipc",
                ],
                implementation_notes="""
                安全IPC实施:

                1. Content Provider安全:
                <provider
                    android:name=".SecureProvider"
                    android:exported="true"
                    android:permission="com.app.READ_DATA"
                    android:readPermission="com.app.READ_DATA"
                    android:writePermission="com.app.WRITE_DATA"
                    android:grantUriPermissions="false">
                    <path-permission
                        android:pathPrefix="/sensitive"
                        android:permission="com.app.SENSITIVE_DATA"/>
                </provider>

                2. Binder IPC安全:
                @Override
                public boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                    // 验证调用者
                    int callingUid = Binder.getCallingUid();
                    if (!isAuthorized(callingUid)) {
                        throw new SecurityException("Unauthorized access");
                    }
                    return super.onTransact(code, data, reply, flags);
                }

                3. Messenger安全:
                   - 验证消息来源
                   - 使用签名级权限
                   - 限制可接收的消息类型

                4. 数据清理:
                   - 传输前加密敏感数据
                   - 使用临时权限授予
                   - 完成后撤销权限
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-10/"],
            ),
        ]

        for req in platform_requirements:
            self.requirements[req.id] = req

    def _add_code_requirements(self) -> None:
        """添加代码质量和构建设置要求"""
        code_requirements = [
            MASVSRequirement(
                id="code-2",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="发布模式构建",
                description="应用程序已在发布模式下构建，适合发布构建的设置",
                verification_rules=["android_aar_jar_debug_enabled", "android_webview_debug"],
                implementation_notes="""
                发布构建配置:

                1. build.gradle配置:
                buildTypes {
                    release {
                        minifyEnabled true
                        proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
                        debuggable false
                        signingConfig signingConfigs.release
                    }
                }

                2. 移除调试代码:
                if (BuildConfig.DEBUG) {
                    // 调试代码
                }

                3. WebView调试:
                if (!BuildConfig.DEBUG) {
                    WebView.setWebContentsDebuggingEnabled(false);
                }
                """,
            ),
            MASVSRequirement(
                id="code-3",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="调试符号移除",
                description="调试符号已从原生二进制文件中删除",
                verification_rules=[],
                implementation_notes="""
                符号剥离:

                1. NDK构建配置:
                android {
                    buildTypes {
                        release {
                            ndk {
                                debugSymbolLevel 'NONE'
                            }
                        }
                    }
                }

                2. CMake配置:
                set(CMAKE_BUILD_TYPE Release)
                set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -s")

                3. 手动剥离:
                strip --strip-all libnative.so
                """,
            ),
            MASVSRequirement(
                id="code-4",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="调试代码移除",
                description="调试代码和开发人员辅助代码已被删除，应用程序不记录详细错误或调试消息",
                verification_rules=["android_logging"],
                implementation_notes="""
                调试代码清理:

                1. ProGuard/R8规则:
                -assumenosideeffects class android.util.Log {
                    public static *** d(...);
                    public static *** v(...);
                    public static *** i(...);
                    public static *** w(...);
                    public static *** e(...);
                }

                2. 条件编译:
                if (BuildConfig.DEBUG) {
                    // 仅在调试版本执行
                }

                3. 使用专业日志库:
                Timber.plant(new ReleaseTree());
                """,
            ),
            MASVSRequirement(
                id="code-7",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="安全异常处理",
                description="应用程序捕获并安全地处理可能的异常",
                verification_rules=[],
                implementation_notes="""
                异常处理最佳实践:

                1. 全局异常处理:
                Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
                    @Override
                    public void uncaughtException(Thread thread, Throwable throwable) {
                        // 记录错误（不包含敏感信息）
                        // 清理敏感数据
                        // 优雅地终止应用
                    }
                });

                2. 特定异常处理:
                try {
                    // 敏感操作
                } catch (SpecificException e) {
                    // 记录通用错误信息
                    logger.error("Operation failed: " + e.getClass().getSimpleName());
                    // 不要记录堆栈跟踪或敏感数据
                }

                3. 资源清理:
                try (FileInputStream fis = new FileInputStream(file)) {
                    // 使用资源
                } // 自动关闭
                """,
            ),
            MASVSRequirement(
                id="code-9",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="字节码混淆",
                description="应用程序提供了某种形式的反篡改和反调试措施",
                verification_rules=[],
                implementation_notes="""
                代码混淆配置:

                1. ProGuard/R8基础规则:
                -keepattributes Signature
                -keepattributes *Annotation*
                -keepattributes EnclosingMethod

                # 混淆类名和成员名
                -repackageclasses ''
                -allowaccessmodification

                2. 保护敏感类:
                -keep class com.example.security.** { *; }

                3. 字符串加密:
                -obfuscationdictionary proguard-dict.txt
                -classobfuscationdictionary proguard-dict.txt
                -packageobfuscationdictionary proguard-dict.txt

                4. 高级混淆工具:
                - DexGuard
                - Allatori
                - ProGuard+
                """,
            ),
            # === MASVS 2.1 CODE 新增要求 ===
            MASVSRequirement(
                id="code-1",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="签名验证",
                description="应用使用有效证书签名并发布，私钥得到妥善保护",
                verification_rules=[
                    "android_signing_v2",
                    "android_signing_v3",
                    "android_signing_key",
                ],
                implementation_notes="""
                应用签名最佳实践:

                1. 使用APK签名方案v2+:
                android {
                    signingConfigs {
                        release {
                            storeFile file("keystore.jks")
                            storePassword System.getenv("KEYSTORE_PASSWORD")
                            keyAlias System.getenv("KEY_ALIAS")
                            keyPassword System.getenv("KEY_PASSWORD")
                            // 强制使用v2签名
                            v2SigningEnabled true
                            v3SigningEnabled true
                        }
                    }
                }

                2. 私钥保护:
                   - 使用HSM或安全密钥管理服务
                   - Google Play App Signing委托密钥管理
                   - 密钥轮换计划
                   - 访问控制和审计日志

                3. 证书固定信息:
                   - 至少2048位RSA密钥
                   - SHA-256或更强的哈希算法
                   - 证书有效期管理

                4. 验证签名完整性:
                PackageInfo info = getPackageManager()
                    .getPackageInfo(getPackageName(), PackageManager.GET_SIGNATURES);
                Signature[] signatures = info.signatures;
                // 验证签名哈希
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-CODE-1/",
                    "https://developer.android.com/studio/publish/app-signing",
                ],
            ),
            MASVSRequirement(
                id="code-5",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L1, MASVSLevel.L2],
                title="第三方库安全",
                description="应用所使用的第三方库没有已知漏洞",
                verification_rules=["android_dependency_check", "android_vulnerable_library"],
                implementation_notes="""
                依赖项安全管理:

                1. 依赖项扫描工具:
                   - OWASP Dependency-Check
                   - Snyk
                   - WhiteSource/Mend
                   - GitHub Dependabot

                2. Gradle配置:
                plugins {
                    id "org.owasp.dependencycheck" version "8.0.0"
                }

                dependencyCheck {
                    failBuildOnCVSS = 7  // CVSS 7+阻断构建
                    suppressionFile = 'dependency-suppressions.xml'
                }

                3. 版本锁定:
                implementation("com.example:library:1.2.3") {
                    // 锁定版本，避免意外升级
                    version {
                        strictly '1.2.3'
                    }
                }

                4. 定期审计流程:
                   - 每月自动扫描依赖项
                   - 订阅安全公告(NVD, GitHub Advisory)
                   - 建立紧急补丁流程
                   - 记录依赖项SBOM (Software Bill of Materials)

                5. 依赖项最小化:
                   - 定期移除未使用的依赖
                   - 优先使用维护活跃的库
                   - 避免过度依赖大型框架
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-CODE-5/",
                    "https://owasp.org/www-project-dependency-check/",
                ],
            ),
            MASVSRequirement(
                id="code-6",
                category=MASVSCategory.CODE,
                level=[MASVSLevel.L2],
                title="内存安全",
                description="应用防止内存损坏漏洞，如缓冲区溢出、UAF等",
                verification_rules=[
                    "android_native_code",
                    "android_jni_check",
                    "android_memory_safety",
                ],
                implementation_notes="""
                内存安全措施:

                1. 原生代码安全编译选项:
                android {
                    defaultConfig {
                        externalNativeBuild {
                            cmake {
                                cFlags "-fstack-protector-strong -D_FORTIFY_SOURCE=2"
                                cppFlags "-fstack-protector-strong -D_FORTIFY_SOURCE=2"
                            }
                        }
                    }
                }

                2. 使用安全的内存分配:
                // 使用calloc替代malloc(自动清零)
                void* ptr = calloc(count, size);

                // 边界检查
                if (index >= array_size) {
                    return ERROR_OUT_OF_BOUNDS;
                }

                3. 启用Address Sanitizer:
                externalNativeBuild {
                    cmake {
                        arguments "-DANDROID_ARM_MODE=arm",
                                  "-DCMAKE_CXX_FLAGS=-fsanitize=address"
                    }
                }

                4. 内存安全语言:
                   - 考虑使用Rust替代C/C++关键模块
                   - 使用智能指针管理内存
                   - RAII模式确保资源释放

                5. 动态分析:
                   - Valgrind内存检查
                   - ASan/MSan/TSan运行时检测
                   - Fuzzing测试边界条件
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-CODE-6/",
                    "https://source.android.com/devices/tech/debug/asan",
                ],
            ),
        ]

        for req in code_requirements:
            self.requirements[req.id] = req

    def _add_resilience_requirements(self) -> None:
        """添加抵御能力要求（R级别）"""
        resilience_requirements = [
            MASVSRequirement(
                id="resilience-1",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="Root/越狱检测",
                description="应用程序检测并响应已root或越狱设备的存在",
                verification_rules=[
                    "android_detect_root",
                    "android_dexguard_root_detection",
                    "android_su_detect",
                ],
                implementation_notes="""
                Root检测实施:

                1. 检查su二进制文件:
                String[] paths = {
                    "/system/bin/su", "/system/xbin/su", "/sbin/su",
                    "/system/su", "/system/bin/.ext/su", "/system/usr/we-need-root/su"
                };

                2. 检查Root应用:
                String[] packages = {
                    "com.koushikdutta.superuser",
                    "eu.chainfire.supersu",
                    "com.noshufou.android.su"
                };

                3. 检查系统属性:
                String buildTags = android.os.Build.TAGS;
                if (buildTags != null && buildTags.contains("test-keys")) {
                    // 可能是root设备
                }

                4. 使用SafetyNet API:
                SafetyNet.getClient(this).attest(nonce, API_KEY)
                    .addOnSuccessListener(this, response -> {
                        // 解析JWS响应
                    });
                """,
            ),
            MASVSRequirement(
                id="resilience-2",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="调试器检测",
                description="应用程序检测并响应调试器的存在",
                verification_rules=["android_debuggable", "android_debugger_detect"],
                implementation_notes="""
                调试器检测方法:

                1. 检查调试器连接:
                if (Debug.isDebuggerConnected()) {
                    // 调试器已连接
                    System.exit(0);
                }

                2. 检查调试标志:
                if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                    // 应用可调试
                }

                3. 时间检测:
                long start = System.currentTimeMillis();
                // 执行敏感操作
                long end = System.currentTimeMillis();
                if ((end - start) > THRESHOLD) {
                    // 可能在调试
                }

                4. 进程检查:
                ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
                List<RunningAppProcessInfo> processes = am.getRunningAppProcesses();
                // 检查调试进程
                """,
            ),
            MASVSRequirement(
                id="resilience-3",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="篡改检测",
                description="应用程序检测并响应其自身沙箱中可执行文件和关键数据的篡改",
                verification_rules=[
                    "android_tamper_detect",
                    "android_certificate_tamper",
                    "android_package_tamper",
                ],
                implementation_notes="""
                篡改检测实施:

                1. APK签名验证:
                PackageInfo packageInfo = getPackageManager().getPackageInfo(
                    getPackageName(), PackageManager.GET_SIGNATURES);
                Signature[] signatures = packageInfo.signatures;
                // 验证签名哈希

                2. 文件完整性检查:
                // 计算classes.dex哈希
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                FileInputStream fis = new FileInputStream(new File(getPackageCodePath()));
                byte[] buffer = new byte[8192];
                int read;
                while ((read = fis.read(buffer)) != -1) {
                    md.update(buffer, 0, read);
                }
                byte[] hash = md.digest();
                // 比较预期哈希

                3. 代码完整性:
                // 检查关键方法是否被hook
                Method method = Class.forName("com.example.Critical").getDeclaredMethod("sensitiveMethod");
                if (method.getModifiers() != expectedModifiers) {
                    // 可能被篡改
                }
                """,
            ),
            MASVSRequirement(
                id="resilience-4",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="逆向工具检测",
                description="应用程序检测并响应设备上广泛使用的逆向工程工具和框架的存在",
                verification_rules=["android_detect_frida"],
                implementation_notes="""
                逆向工具检测:

                1. Frida检测:
                // 检查Frida server端口
                try {
                    Socket socket = new Socket("127.0.0.1", 27047);
                    socket.close();
                    // Frida可能在运行
                } catch (Exception e) {
                    // 正常
                }

                // 检查Frida相关文件
                File frida = new File("/data/local/tmp/frida-server");
                if (frida.exists()) {
                    // 检测到Frida
                }

                2. Xposed检测:
                // 检查Xposed类
                try {
                    Class.forName("de.robv.android.xposed.XposedBridge");
                    // Xposed存在
                } catch (ClassNotFoundException e) {
                    // 正常
                }

                3. 内存扫描:
                // 扫描特征字符串
                String[] signatures = {"LIBFRIDA", "gadget", "xposed"};
                """,
            ),
            MASVSRequirement(
                id="resilience-5",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="模拟器检测",
                description="应用程序检测并响应在模拟器中运行",
                verification_rules=["android_emulator_detect"],
                implementation_notes="""
                模拟器检测技术:

                1. 检查系统属性:
                String[] properties = {
                    "ro.hardware",
                    "ro.kernel.qemu",
                    "ro.product.model",
                    "ro.product.manufacturer"
                };

                2. 检查文件:
                String[] files = {
                    "/dev/socket/qemud",
                    "/dev/qemu_pipe",
                    "/system/lib/libc_malloc_debug_qemu.so",
                    "/sys/qemu_trace"
                };

                3. 检查电话号码:
                TelephonyManager tm = (TelephonyManager) getSystemService(TELEPHONY_SERVICE);
                String phoneNumber = tm.getLine1Number();
                if ("15555215554".equals(phoneNumber)) {
                    // 可能是模拟器
                }

                4. CPU信息检查:
                String cpuInfo = readCpuInfo();
                if (cpuInfo.contains("goldfish")) {
                    // 模拟器
                }
                """,
            ),
            MASVSRequirement(
                id="resilience-6",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="内存保护",
                description="应用程序检测并响应其自身内存空间中代码和数据的篡改",
                verification_rules=[],
                implementation_notes="""
                内存保护措施:

                1. 代码段校验:
                // 定期检查代码段哈希
                long codeBase = getCodeBaseAddress();
                byte[] codeHash = calculateHash(codeBase, codeSize);
                if (!Arrays.equals(codeHash, expectedHash)) {
                    // 代码被修改
                }

                2. 关键变量加密:
                // 使用XOR或更复杂的加密保护关键变量
                private int encryptedValue = 0x12345678 ^ KEY;

                private int getValue() {
                    return encryptedValue ^ KEY;
                }

                3. 反Hook检测:
                // 检查PLT/GOT表
                // 检查inline hook
                // 验证系统调用

                4. 堆栈保护:
                // 使用canary值
                // 检查返回地址
                """,
            ),
            MASVSRequirement(
                id="resilience-7",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="多重保护机制",
                description="应用程序在其整个生命周期中实施多种检测机制，并适当地响应",
                verification_rules=["android_safetynet"],
                implementation_notes="""
                综合保护策略:

                1. 分层检测:
                public class SecurityManager {
                    private final List<SecurityCheck> checks = Arrays.asList(
                        new RootDetection(),
                        new DebuggerDetection(),
                        new TamperDetection(),
                        new EmulatorDetection(),
                        new FridaDetection()
                    );

                    public void performSecurityChecks() {
                        for (SecurityCheck check : checks) {
                            if (!check.isSecure()) {
                                handleSecurityViolation(check.getType());
                            }
                        }
                    }
                }

                2. 随机化检测:
                // 随机时间间隔
                // 随机检测顺序
                // 随机响应方式

                3. 服务器验证:
                // SafetyNet Attestation
                // 自定义设备指纹
                // 行为分析

                4. 响应策略:
                // 功能降级
                // 数据清理
                // 静默报告
                """,
            ),
            MASVSRequirement(
                id="resilience-8",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="运行时保护",
                description="应用程序实施运行时自我保护（RASP）",
                verification_rules=[],
                implementation_notes="""
                RASP实施要点:

                1. 动态代码混淆:
                // 运行时解密关键代码
                // 动态加载类
                // 代码变形

                2. 控制流混淆:
                // 添加虚假分支
                // 扁平化控制流
                // 不透明谓词

                3. 白盒加密:
                // 将密钥嵌入算法
                // 查找表实现
                // 动态密钥生成

                4. 自修复机制:
                // 检测到篡改时恢复
                // 动态修复被hook的函数
                // 重新加载关键组件

                示例框架集成:
                - DexGuard
                - Arxan
                - Promon SHIELD
                - AppSealing
                """,
            ),
            # === MASVS 2.1 RESILIENCE 新增要求 ===
            MASVSRequirement(
                id="resilience-9",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="设备绑定",
                description="应用使用设备绑定功能，将关键数据与特定设备关联",
                verification_rules=[
                    "android_device_binding",
                    "android_device_id",
                    "android_hardware_attestation",
                ],
                implementation_notes="""
                设备绑定实施:

                1. 生成设备指纹:
                String getDeviceFingerprint() {
                    StringBuilder sb = new StringBuilder();
                    sb.append(Build.BRAND);
                    sb.append(Build.DEVICE);
                    sb.append(Build.HARDWARE);
                    sb.append(Build.MANUFACTURER);
                    sb.append(Build.MODEL);
                    sb.append(Build.PRODUCT);
                    // 使用密钥派生生成唯一指纹
                    return hashWithSalt(sb.toString(), getAppSalt());
                }

                2. Android Key Attestation:
                KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    "device_key",
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build();

                KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
                kpg.initialize(spec);
                KeyPair keyPair = kpg.generateKeyPair();

                3. 安全存储绑定:
                   - 使用设备密钥加密敏感数据
                   - StrongBox支持的密钥存储
                   - 设备变更时触发重新认证

                4. 服务器端验证:
                   - 验证设备指纹一致性
                   - 检测设备克隆
                   - 异常设备行为告警
                """,
                references=[
                    "https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-9/",
                    "https://developer.android.com/training/articles/security-key-attestation",
                ],
            ),
            MASVSRequirement(
                id="resilience-10",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="混淆有效性",
                description="代码混淆有效阻止静态分析和动态分析",
                verification_rules=["android_obfuscation", "android_proguard", "android_dexguard"],
                implementation_notes="""
                混淆有效性验证:

                1. 类名和方法名混淆:
                # ProGuard配置
                -repackageclasses ''
                -flattenpackagehierarchy ''
                -obfuscationdictionary dictionary.txt
                -classobfuscationdictionary dictionary.txt
                -packageobfuscationdictionary dictionary.txt

                2. 控制流混淆:
                   - 控制流扁平化
                   - 虚假控制流注入
                   - 不透明谓词

                3. 字符串加密:
                   - 静态字符串运行时解密
                   - 多层加密算法
                   - 动态密钥生成

                4. 代码虚拟化:
                   - 关键函数转为虚拟机字节码
                   - 自定义指令集
                   - 动态调度

                5. 验证混淆效果:
                   - jadx/JEB反编译测试
                   - Frida动态hook测试
                   - 自动化逆向难度评估

                6. 商业工具:
                   - DexGuard (高级混淆)
                   - iXGuard (iOS)
                   - Arxan
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-10/"],
            ),
            MASVSRequirement(
                id="resilience-11",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="运行环境验证",
                description="应用验证运行环境的完整性，检测虚拟化和沙箱环境",
                verification_rules=[
                    "android_emulator_detect",
                    "android_virtualization",
                    "android_sandbox_detect",
                ],
                implementation_notes="""
                运行环境验证:

                1. 模拟器检测:
                boolean isEmulator() {
                    return Build.FINGERPRINT.startsWith("generic")
                        || Build.FINGERPRINT.startsWith("unknown")
                        || Build.MODEL.contains("google_sdk")
                        || Build.MODEL.contains("Emulator")
                        || Build.MODEL.contains("Android SDK")
                        || Build.MANUFACTURER.contains("Genymotion")
                        || (Build.BRAND.startsWith("generic") && Build.DEVICE.startsWith("generic"))
                        || "google_sdk".equals(Build.PRODUCT)
                        || checkQemuFiles()
                        || checkTelephonyInfo();
                }

                2. 虚拟化环境检测:
                   - 检查CPU特性(cpuinfo)
                   - 检测虚拟化驱动
                   - 传感器数据验证
                   - GPU渲染验证

                3. 沙箱应用检测:
                String[] sandboxApps = {
                    "com.android.vending.billing.InAppBillingService.COIN",
                    "com.chelpus.lackypatch",
                    "com.dimonvideo.luckypatcher",
                    "com.android.vending.billing.InAppBillingService.LUCK"
                };

                4. Hook框架检测:
                   - Xposed模块检测
                   - Frida进程/端口检测
                   - 内存特征检测

                5. 响应策略:
                   - 功能限制模式
                   - 服务器验证
                   - 静默上报
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-11/"],
            ),
            MASVSRequirement(
                id="resilience-12",
                category=MASVSCategory.RESILIENCE,
                level=[MASVSLevel.R],
                title="逆向工程防护",
                description="应用实施全面的逆向工程防护措施",
                verification_rules=[
                    "android_anti_reverse",
                    "android_native_protection",
                    "android_dynamic_analysis",
                ],
                implementation_notes="""
                逆向工程防护策略:

                1. 反调试多层防护:
                   - ptrace自附加
                   - /proc/self/status监控
                   - 时间差检测
                   - 信号处理检测

                2. 完整性保护:
                void checkIntegrity() {
                    // DEX文件校验
                    byte[] dexCrc = getDexCrc();
                    if (!Arrays.equals(dexCrc, EXPECTED_CRC)) {
                        onTamperDetected();
                    }

                    // 签名校验
                    if (!verifySignature()) {
                        onTamperDetected();
                    }

                    // 原生库校验
                    if (!verifyNativeLibraries()) {
                        onTamperDetected();
                    }
                }

                3. 动态分析对抗:
                   - Frida检测和反制
                   - 内存扫描检测
                   - Hook点监控

                4. 多层保护架构:
                   ┌─────────────────────────────┐
                   │     应用层(Java/Kotlin)     │
                   │   - 代码混淆/字符串加密     │
                   ├─────────────────────────────┤
                   │     原生层(C/C++)           │
                   │   - 反调试/完整性检查       │
                   ├─────────────────────────────┤
                   │     内核层检测              │
                   │   - Root/虚拟化检测         │
                   └─────────────────────────────┘

                5. 持续保护:
                   - 周期性完整性检查
                   - 随机化检测时机
                   - 多线程分布式检测
                """,
                references=["https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-12/"],
            ),
        ]

        for req in resilience_requirements:
            self.requirements[req.id] = req
