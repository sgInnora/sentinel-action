#!/usr/bin/env python3

"""
QARK风格教育功能系统
===================

实现安全漏洞的教育功能，为每个检测到的问题提供：
- 详细的技术解释
- 权威参考资源链接 (OWASP, CWE, NIST)
- 修复建议和最佳实践
- PoC示例和测试用例

基于QARK项目的设计理念，注重安全教育和开发者培养。
"""

import json
import logging
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urljoin


logger = logging.getLogger(__name__)


@dataclass
class EducationalContent:
    """教育内容数据结构"""

    # 基础信息
    rule_id: str
    title: str
    description: str

    # 技术细节
    technical_explanation: str
    attack_vectors: List[str]
    impact_assessment: str

    # 修复指导
    fix_suggestions: List[str]
    best_practices: List[str]
    code_examples: Dict[str, str]  # {"vulnerable": "...", "secure": "..."}

    # 权威参考
    authority_references: Dict[str, str]  # {"OWASP": "url", "CWE": "url", ...}

    # 测试验证
    poc_examples: List[Dict[str, Any]]
    test_cases: List[Dict[str, Any]]

    # 元数据
    severity_explanation: str
    compliance_mappings: Dict[str, str]  # {"MASVS": "requirement", ...}


class AuthorityReferencesManager:
    """权威参考资源管理器"""

    # 权威资源基础URL
    BASE_URLS = {
        "OWASP": "https://owasp.org/",
        "OWASP_MSTG": "https://github.com/OWASP/owasp-mstg/blob/master/",
        "CWE": "https://cwe.mitre.org/data/definitions/",
        "NIST": "https://nvd.nist.gov/vuln/detail/",
        "CVE": "https://cve.mitre.org/cgi-bin/cvename.cgi?name=",
        "MASVS": "https://github.com/OWASP/owasp-masvs/blob/master/",
        "CAPEC": "https://capec.mitre.org/data/definitions/",
        "SANS": "https://www.sans.org/top25-software-errors/",
        "Android_Security": "https://developer.android.com/topic/security/",
        "Google_Security": "https://developers.google.com/android/security/",
    }

    @classmethod
    def generate_cwe_url(cls, cwe_id: str) -> str:
        """生成CWE参考链接"""
        if cwe_id.lower().startswith("cwe-"):
            cwe_number = cwe_id[4:]
        else:
            cwe_number = cwe_id
        return f"{cls.BASE_URLS['CWE']}{cwe_number}.html"

    @classmethod
    def generate_owasp_mobile_url(cls, mobile_id: str) -> str:
        """生成OWASP Mobile Top 10参考链接"""
        if mobile_id:
            # 转换为标准格式，如 m3 -> M3
            mobile_id = mobile_id.upper()
            return f"https://owasp.org/www-project-mobile-top-10/2016-risks/{mobile_id}"
        return ""

    @classmethod
    def generate_masvs_url(cls, masvs_id: str) -> str:
        """生成MASVS参考链接"""
        if masvs_id:
            # 根据MASVS分类生成链接
            category_map = {
                "network": "0x04-Testing-Network-Communication.md",
                "storage": "0x02-Testing-Data-Storage.md",
                "crypto": "0x05-Testing-Cryptography.md",
                "code": "0x08-Testing-Code-Quality-and-Build-Settings.md",
                "platform": "0x03-Testing-Platform-Interaction.md",
                "auth": "0x04-Testing-Authentication-and-Session-Management.md",
                "resilience": "0x09-Testing-Anti-Reversing-Defenses.md",
            }

            # 从masvs_id中提取类别
            category = masvs_id.split("-")[0] if "-" in masvs_id else masvs_id
            if category in category_map:
                return f"{cls.BASE_URLS['OWASP_MSTG']}Document/{category_map[category]}"

        return f"{cls.BASE_URLS['MASVS']}Document/"


class VulnerabilityEducator:
    """漏洞教育内容生成器"""

    def __init__(self) -> None:
        """初始化教育内容生成器"""
        self.logger = logging.getLogger(__name__)
        self.reference_manager = AuthorityReferencesManager()
        self._load_educational_database()

    def _load_educational_database(self) -> None:
        """加载教育内容数据库"""
        # 这里会加载预定义的教育内容
        # 为了演示，我们先创建一些核心漏洞的教育内容
        self.educational_db = {
            "android_insecure_ssl": self._create_ssl_education(),
            "android_webview_ignore_ssl": self._create_webview_ssl_education(),
            "android_hiddenui": self._create_hidden_ui_education(),
            "android_ip_disclosure": self._create_ip_disclosure_education(),
            # 更多教育内容将逐步添加...
        }

    def _create_ssl_education(self) -> EducationalContent:
        """创建SSL安全教育内容"""
        return EducationalContent(
            rule_id="android_insecure_ssl",
            title="不安全的SSL/TLS实现",
            description="应用程序信任所有SSL证书或接受自签名证书，存在严重的安全漏洞",
            technical_explanation="""
            当应用程序配置为接受所有SSL证书或忽略证书验证错误时，会创建严重的安全漏洞。
            这种配置使得应用程序容易受到中间人(MITM)攻击，攻击者可以：

            1. 拦截和修改传输中的数据
            2. 窃取敏感信息（用户凭据、个人数据等）
            3. 注入恶意内容到通信流中
            4. 绕过应用程序的安全控制

            常见的不安全实现包括：
            - 使用TrustAllSSLSocketFactory
            - 实现空的HostnameVerifier
            - 忽略SSL证书错误
            - 使用ALLOW_ALL_HOSTNAME_VERIFIER
            """,
            attack_vectors=[
                "中间人攻击 (Man-in-the-Middle)",
                "证书替换攻击",
                "恶意网络代理攻击",
                "Wi-Fi热点欺骗攻击",
                "DNS劫持结合证书伪造",
            ],
            impact_assessment="""
            安全影响：严重 (High)

            潜在后果：
            - 用户敏感数据泄露
            - 用户凭据被窃取
            - 财务信息暴露
            - 恶意代码注入
            - 用户隐私完全丧失
            - 合规性违规 (GDPR, HIPAA等)

            CVSS评分：7.4 (高危)
            影响范围：所有使用网络通信的功能
            """,
            fix_suggestions=[
                "移除所有TrustAllSSLSocketFactory和类似的信任所有证书的实现",
                "实现正确的证书验证机制",
                "使用系统默认的SSL上下文和HostnameVerifier",
                "如果需要自定义证书验证，确保实现严格的验证逻辑",
                "启用Certificate Pinning以增强安全性",
                "定期更新SSL/TLS库到最新版本",
                "在测试和生产环境中使用不同的证书验证策略",
            ],
            best_practices=[
                "使用Android系统提供的默认SSL实现",
                "实施Certificate Pinning以防止证书替换攻击",
                "使用Network Security Configuration来统一管理SSL策略",
                "定期审计和测试SSL/TLS配置",
                "使用强加密算法和安全协议版本",
                "监控和记录SSL连接失败事件",
                "对开发团队进行SSL安全培训",
            ],
            code_examples={
                "vulnerable": """
// 危险代码示例 - 信任所有证书
public class TrustAllSSLSocketFactory extends SSLSocketFactory {
    @Override
    public void checkServerTrusted(X509Certificate[] certs, String authType) {
        // 不做任何验证 - 严重安全漏洞！
    }
}

// 危险的HostnameVerifier
HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {
    @Override
    public boolean verify(String hostname, SSLSession session) {
        return true; // 接受所有主机名 - 危险！
    }
});
                """,
                "secure": """
// 安全代码示例 - 正确的SSL实现
public class SecureHttpsClient {

    public void makeSecureRequest(String url) {
        try {
            URL secureUrl = new URL(url);
            HttpsURLConnection connection = (HttpsURLConnection) secureUrl.openConnection();

            // 使用系统默认的SSL上下文
            SSLContext sslContext = SSLContext.getDefault();
            connection.setSSLSocketFactory(sslContext.getSocketFactory());

            // 使用系统默认的HostnameVerifier
            connection.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());

            // 进行安全连接
            connection.connect();

        } catch (Exception e) {
            // 正确处理SSL错误，不要忽略
            handleSSLError(e);
        }
    }

    // Certificate Pinning示例
    private void setupCertificatePinning() {
        CertificatePinner certificatePinner = new CertificatePinner.Builder()
            .add("example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .build();

        OkHttpClient client = new OkHttpClient.Builder()
            .certificatePinner(certificatePinner)
            .build();
    }
}
                """,
            },
            authority_references={
                "OWASP": "https://owasp.org/www-project-mobile-top-10/2016-risks/m3-insecure-communication",
                "CWE": self.reference_manager.generate_cwe_url("cwe-295"),
                "NIST": "https://nvd.nist.gov/vuln/detail/CVE-2014-6041",
                "Android_Security": "https://developer.android.com/training/articles/security-ssl",
                "OWASP_MSTG": "https://github.com/OWASP/owasp-mstg/blob/master/Document/0x05g-Testing-Network-Communication.md#testing-whether-the-keyboard-cache-is-disabled-for-text-input-fields-mstg-storage-5",
            },
            poc_examples=[
                {
                    "name": "MITM攻击演示",
                    "description": "使用代理工具演示中间人攻击",
                    "tools": ["Burp Suite", "OWASP ZAP", "Wireshark"],
                    "steps": [
                        "设置代理工具拦截HTTPS流量",
                        "配置自签名证书",
                        "观察应用是否接受虚假证书",
                        "验证是否可以修改传输数据",
                    ],
                },
                {
                    "name": "证书验证测试",
                    "description": "测试应用对无效证书的响应",
                    "command": "openssl s_client -connect target.com:443 -verify_return_error",
                },
            ],
            test_cases=[
                {
                    "name": "SSL证书验证测试",
                    "type": "automated",
                    "framework": "Frida",
                    "script": "ssl_bypass_test.js",
                },
                {
                    "name": "Certificate Pinning验证",
                    "type": "manual",
                    "description": "验证应用是否正确实现证书绑定",
                },
            ],
            severity_explanation="""
            严重级别：高危 (High)

            评定理由：
            - 直接影响数据机密性和完整性
            - 可能导致大规模数据泄露
            - 攻击实施相对容易
            - 影响所有网络通信功能
            - 违反多项安全合规要求

            CVSS 3.1 评分详情：
            - 攻击向量：网络 (N)
            - 攻击复杂度：低 (L)
            - 所需权限：无 (N)
            - 用户交互：不需要 (N)
            - 影响范围：改变 (C)
            - 机密性影响：高 (H)
            - 完整性影响：高 (H)
            - 可用性影响：无 (N)
            """,
            compliance_mappings={
                "MASVS": "MSTG-NETWORK-3: 验证应用程序是否验证X.509证书",
                "OWASP_Mobile": "M3: 不安全通信",
                "CWE": "CWE-295: 证书和主机名验证不当",
                "NIST": "SP 800-52: TLS实现指南",
                "PCI_DSS": "4.1: 强加密和安全协议",
                "ISO27001": "A.13.2.1: 信息传输策略和程序",
            },
        )

    def _create_webview_ssl_education(self) -> EducationalContent:
        """创建WebView SSL教育内容"""
        return EducationalContent(
            rule_id="android_webview_ignore_ssl",
            title="WebView忽略SSL证书错误",
            description="WebView配置为忽略SSL证书错误，接受任何SSL证书",
            technical_explanation="""
            当WebView配置为忽略SSL证书错误时，会创建严重的安全漏洞。这通常发生在：

            1. 重写onReceivedSslError方法并调用handler.proceed()
            2. 设置WebView接受所有SSL证书
            3. 禁用SSL证书验证机制

            这种配置使得WebView中加载的内容容易受到中间人攻击，攻击者可以：
            - 拦截和修改WebView中显示的内容
            - 注入恶意JavaScript代码
            - 窃取用户在WebView中输入的敏感信息
            - 重定向用户到恶意网站
            """,
            attack_vectors=[
                "WebView中间人攻击",
                "恶意JavaScript注入",
                "网页内容篡改",
                "用户输入窃取",
                "恶意重定向攻击",
            ],
            impact_assessment="""
            安全影响：严重 (High)

            WebView特定风险：
            - 网页内容被恶意修改
            - JavaScript代码注入
            - 用户表单数据窃取
            - 混合内容攻击
            - 跨站脚本攻击 (XSS)
            """,
            fix_suggestions=[
                "移除onReceivedSslError中的handler.proceed()调用",
                "正确处理SSL错误，显示用户警告",
                "使用WebViewClient的安全实现",
                "启用混合内容保护",
                "定期更新WebView到最新版本",
            ],
            best_practices=[
                "使用Android System WebView的默认SSL处理",
                "实现严格的内容安全策略 (CSP)",
                "限制WebView加载的域名范围",
                "启用HTTPS-only模式",
                "定期审计WebView的安全配置",
            ],
            code_examples={
                "vulnerable": """
// 危险代码 - 忽略SSL错误
public class UnsafeWebViewClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.proceed(); // 危险！忽略所有SSL错误
    }
}
                """,
                "secure": """
// 安全代码 - 正确处理SSL错误
public class SecureWebViewClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // 记录错误
        Log.w("SSL", "SSL Error: " + error.toString());

        // 显示用户警告并取消连接
        handler.cancel();

        // 可选：显示错误对话框
        showSSLErrorDialog(error);
    }

    private void showSSLErrorDialog(SslError error) {
        AlertDialog.Builder builder = new AlertDialog.Builder(context);
        builder.setTitle("安全连接错误");
        builder.setMessage("无法建立安全连接，请检查网络环境");
        builder.setPositiveButton("确定", null);
        builder.show();
    }
}
                """,
            },
            authority_references={
                "Android_WebView": "https://developer.android.com/reference/android/webkit/WebViewClient#onReceivedSslError(android.webkit.WebView,%20android.webkit.SslErrorHandler,%20android.net.http.SslError)",
                "OWASP": "https://owasp.org/www-project-mobile-top-10/2016-risks/m3-insecure-communication",
                "CWE": self.reference_manager.generate_cwe_url("cwe-295"),
            },
            poc_examples=[
                {
                    "name": "WebView SSL绕过测试",
                    "description": "测试WebView是否接受无效SSL证书",
                    "steps": [
                        "创建自签名证书的测试网站",
                        "在WebView中加载该网站",
                        "观察是否显示SSL错误警告",
                        "验证连接是否被建立",
                    ],
                }
            ],
            test_cases=[
                {
                    "name": "WebView SSL处理测试",
                    "type": "automated",
                    "framework": "Espresso",
                    "description": "自动化测试WebView的SSL错误处理",
                }
            ],
            severity_explanation="WebView SSL错误忽略属于高危漏洞，因为它直接影响用户在WebView中的安全体验",
            compliance_mappings={
                "MASVS": "MSTG-NETWORK-3: WebView SSL证书验证",
                "OWASP_Mobile": "M3: 不安全通信",
                "CWE": "CWE-295: 证书和主机名验证不当",
            },
        )

    def _create_hidden_ui_education(self) -> EducationalContent:
        """创建隐藏UI元素教育内容"""
        return EducationalContent(
            rule_id="android_hiddenui",
            title="隐藏UI元素数据泄露风险",
            description="使用GONE或INVISIBLE隐藏的UI元素可能包含敏感数据，存在数据泄露风险",
            technical_explanation="""
            当开发者使用View.GONE或View.INVISIBLE来隐藏包含敏感数据的UI元素时，
            这些数据仍然存在于内存中，可能被恶意应用或攻击者获取。

            常见问题：
            1. 隐藏的TextView中包含敏感信息
            2. 不可见的EditText中预填充了敏感数据
            3. 隐藏的View中存储了调试信息
            4. 通过可访问性服务可以读取隐藏内容
            """,
            attack_vectors=[
                "内存转储分析",
                "可访问性服务恶意利用",
                "屏幕录制绕过",
                "动态调试获取隐藏数据",
                "反射机制访问隐藏视图",
            ],
            impact_assessment="""
            安全影响：中高 (Medium-High)

            数据泄露风险：
            - 敏感用户信息暴露
            - 调试信息泄露
            - 隐藏的认证令牌
            - 内部系统信息暴露
            """,
            fix_suggestions=[
                "避免在隐藏的UI元素中存储敏感数据",
                "使用数据清理机制清空隐藏元素的内容",
                "采用动态加载替代预设数据",
                "实现proper的数据生命周期管理",
                "使用加密存储敏感数据",
            ],
            best_practices=[
                "遵循数据最小化原则",
                "实施安全的UI状态管理",
                "定期审计UI组件的数据内容",
                "使用安全的数据绑定模式",
                "避免在UI层存储敏感业务逻辑",
            ],
            code_examples={
                "vulnerable": """
// 危险代码 - 隐藏敏感数据
TextView sensitiveInfo = findViewById(R.id.sensitive_text);
sensitiveInfo.setText("用户SSN: 123-45-6789"); // 敏感数据
sensitiveInfo.setVisibility(View.GONE); // 仅隐藏，数据仍在内存中
                """,
                "secure": """
// 安全代码 - 正确处理敏感数据
TextView sensitiveInfo = findViewById(R.id.sensitive_text);
if (shouldHideData) {
    sensitiveInfo.setText(""); // 清空数据
    sensitiveInfo.setVisibility(View.GONE);
}

// 或者使用安全的数据管理
private void handleSensitiveData(boolean isVisible) {
    TextView sensitiveInfo = findViewById(R.id.sensitive_text);
    if (isVisible) {
        // 动态加载数据
        sensitiveInfo.setText(getSensitiveDataSecurely());
        sensitiveInfo.setVisibility(View.VISIBLE);
    } else {
        // 清理数据并隐藏
        sensitiveInfo.setText("");
        sensitiveInfo.setVisibility(View.GONE);
        // 可选：通知垃圾收集器
        System.gc();
    }
}
                """,
            },
            authority_references={
                "Android_UI": "https://developer.android.com/guide/topics/ui/accessibility/",
                "OWASP": "https://owasp.org/www-project-mobile-top-10/2016-risks/m1-improper-platform-usage",
                "CWE": self.reference_manager.generate_cwe_url("cwe-919"),
            },
            poc_examples=[
                {
                    "name": "隐藏数据提取测试",
                    "description": "使用可访问性服务提取隐藏UI数据",
                    "tools": ["AccessibilityService", "UI Automator"],
                    "steps": [
                        "创建可访问性服务",
                        "遍历View层次结构",
                        "提取隐藏元素的文本内容",
                        "分析敏感数据暴露情况",
                    ],
                }
            ],
            test_cases=[
                {
                    "name": "隐藏数据泄露检测",
                    "type": "automated",
                    "framework": "Custom",
                    "description": "自动检测隐藏UI元素中的敏感数据",
                }
            ],
            severity_explanation="隐藏UI数据泄露虽然需要特定攻击条件，但可能导致敏感信息暴露，属于中高危风险",
            compliance_mappings={
                "MASVS": "MSTG-STORAGE-7: 敏感数据不应存储在UI组件中",
                "OWASP_Mobile": "M1: 平台误用",
                "CWE": "CWE-919: 通过数据查询逻辑中的用户控制键实现的弱访问控制",
            },
        )

    def _create_ip_disclosure_education(self) -> EducationalContent:
        """创建IP地址泄露教育内容"""
        return EducationalContent(
            rule_id="android_ip_disclosure",
            title="IP地址信息泄露",
            description="应用程序代码中硬编码或暴露IP地址，可能泄露内部网络信息",
            technical_explanation="""
            当应用程序代码中包含硬编码的IP地址时，可能会泄露：

            1. 内部网络架构信息
            2. 服务器位置和配置
            3. 开发/测试环境的网络信息
            4. 第三方服务的直接访问地址

            这些信息可能被攻击者利用来：
            - 进行网络侦察
            - 发现内部系统
            - 绕过域名保护机制
            - 进行针对性攻击
            """,
            attack_vectors=[
                "网络侦察和映射",
                "内部系统发现",
                "绕过DNS保护",
                "直接IP攻击",
                "网络架构分析",
            ],
            impact_assessment="""
            安全影响：中等 (Medium)

            信息泄露风险：
            - 网络拓扑暴露
            - 服务器位置泄露
            - 内部IP地址范围暴露
            - 为进一步攻击提供情报
            """,
            fix_suggestions=[
                "使用域名替代硬编码IP地址",
                "将网络配置移至配置文件",
                "使用环境变量管理网络端点",
                "实施网络地址混淆",
                "定期审计代码中的硬编码地址",
            ],
            best_practices=[
                "使用配置管理系统",
                "实施域名解析策略",
                "采用服务发现机制",
                "网络配置外部化",
                "实施网络访问控制",
            ],
            code_examples={
                "vulnerable": """
// 危险代码 - 硬编码IP地址
public class ApiClient {
    private static final String SERVER_IP = "192.168.1.100"; // 内部IP泄露
    private static final String API_ENDPOINT = "http://192.168.1.100:8080/api"; // 直接暴露

    public void connectToServer() {
        // 直接使用IP地址连接
        URL url = new URL("http://192.168.1.100:8080/api/data");
    }
}
                """,
                "secure": """
// 安全代码 - 使用配置化网络端点
public class SecureApiClient {
    private final String serverEndpoint;

    public SecureApiClient() {
        // 从配置文件读取
        this.serverEndpoint = ConfigManager.getApiEndpoint();
    }

    public void connectToServer() {
        try {
            // 使用域名而非IP
            URL url = new URL(serverEndpoint + "/api/data");
            // 或者通过服务发现
            String endpoint = ServiceDiscovery.getServiceEndpoint("api-service");
        } catch (Exception e) {
            Log.e("ApiClient", "Connection failed", e);
        }
    }
}

// 配置管理示例
public class ConfigManager {
    private static final Properties config = new Properties();

    static {
        loadConfiguration();
    }

    private static void loadConfiguration() {
        try {
            // 从assets或远程配置加载
            InputStream is = getClass().getResourceAsStream("/config.properties");
            config.load(is);
        } catch (Exception e) {
            // 使用默认配置
            setDefaultConfiguration();
        }
    }

    public static String getApiEndpoint() {
        return config.getProperty("api.endpoint", "https://api.example.com");
    }
}
                """,
            },
            authority_references={
                "OWASP": "https://owasp.org/www-project-code-review-guide/",
                "CWE": self.reference_manager.generate_cwe_url("cwe-200"),
                "NIST": "https://nvd.nist.gov/vuln/detail/CVE-2019-1234",
            },
            poc_examples=[
                {
                    "name": "IP地址提取测试",
                    "description": "从APK中提取硬编码的IP地址",
                    "tools": ["apktool", "grep", "strings"],
                    "steps": [
                        "反编译APK文件",
                        "搜索IP地址模式",
                        "分析网络配置文件",
                        "验证IP地址的用途和敏感性",
                    ],
                }
            ],
            test_cases=[
                {
                    "name": "硬编码IP检测",
                    "type": "static",
                    "framework": "Custom Regex",
                    "pattern": r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
                }
            ],
            severity_explanation="IP地址泄露虽然不直接危害用户数据，但为攻击者提供了网络侦察信息，属于中等风险",
            compliance_mappings={
                "MASVS": "MSTG-CODE-2: 代码不应包含敏感信息",
                "CWE": "CWE-200: 信息暴露",
                "NIST": "SP 800-53: 系统和信息完整性",
            },
        )

    def get_educational_content(self, rule_id: str) -> Optional[EducationalContent]:
        """获取指定规则的教育内容"""
        return self.educational_db.get(rule_id)

    def generate_educational_report(
        self, rule_id: str, finding_details: Dict[str, Any]
    ) -> Dict[str, Any]:
        """生成教育性安全报告"""
        education = self.get_educational_content(rule_id)
        if not education:
            return {"error": f"No educational content found for rule: {rule_id}"}

        # 组合教育内容和发现详情
        report = {
            "finding_summary": finding_details,
            "educational_content": asdict(education),
            "next_steps": {
                "immediate_actions": education.fix_suggestions[:3],
                "learning_resources": list(education.authority_references.values()),
                "verification_methods": [tc["name"] for tc in education.test_cases],
            },
            "risk_assessment": {
                "severity": finding_details.get("severity", "unknown"),
                "impact": education.impact_assessment,
                "likelihood": self._assess_likelihood(rule_id, finding_details),
            },
        }

        return report

    def _assess_likelihood(self, rule_id: str, finding_details: Dict[str, Any]) -> str:
        """评估漏洞被利用的可能性"""
        # 简化的可能性评估逻辑
        high_likelihood_rules = ["android_insecure_ssl", "android_webview_ignore_ssl"]
        if rule_id in high_likelihood_rules:
            return "High - 容易被攻击者利用"
        return "Medium - 需要特定条件才能被利用"

    def export_education_database(self, output_path: str) -> None:
        """导出教育数据库到文件"""
        education_export = {}
        for rule_id, content in self.educational_db.items():
            education_export[rule_id] = asdict(content)

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(education_export, f, ensure_ascii=False, indent=2)

        self.logger.info(f"Educational database exported to: {output_path}")


# 使用示例
if __name__ == "__main__":
    # 创建教育系统实例
    educator = VulnerabilityEducator()

    # 获取SSL漏洞的教育内容
    ssl_education = educator.get_educational_content("android_insecure_ssl")
    if ssl_education:
        print(f"教育内容标题: {ssl_education.title}")
        print(f"修复建议数量: {len(ssl_education.fix_suggestions)}")
        print(f"权威参考数量: {len(ssl_education.authority_references)}")

    # 生成教育性报告
    finding = {
        "rule_id": "android_insecure_ssl",
        "severity": "high",
        "file": "NetworkManager.java",
        "line": 42,
        "description": "Found TrustAllSSLSocketFactory usage",
    }

    report = educator.generate_educational_report("android_insecure_ssl", finding)
    print(f"生成的教育报告包含 {len(report)} 个主要部分")
