/*
 * Sentinel 干净室 YARA 规则 v1 — Android 加固/混淆检测
 *
 * absorption #41 (YARA) + #23 (APKiD 分类法, clean-room)
 *
 * 分类思想借用 APKiD (packers/compilers/obfuscators), 特征自写:
 * - 规则 1-7: 厂商壳资产/类名指纹 (高置信 — 公开技术文档特征)
 * - 规则 8-9: 壳行为与 DEX 结构异常 (中/低置信 — 防未知壳)
 * - 规则 10: 混淆器通用特征
 *
 * Clean-room 声明: 未复制 APKiD 原文规则 (GPLv3); 仅借分类维度。
 * Vendor: 2026-10-27 / absorption_ledger #41+#23
 */

rule shell_qihoo360_assets {
  meta:
    target = "packer"
    vendor = "360 Jiagu"
    confidence = "high"
    absorption_id = "41"
  strings:
    $a = "libjiagu.so"
    $b = "com/qihoo/util/StubApp"
    $c = "libjiagu_a64.so"
  condition: any of them
}

rule shell_tencent_legu {
  meta:
    target = "packer"
    vendor = "Tencent Legu"
    confidence = "high"
    absorption_id = "41"
  strings:
    $a = "libshella-"
    $b = "mix.dex"
    $c = "com/tencent/StubShell"
  condition: any of them
}

rule shell_ijiami {
  meta:
    target = "packer"
    vendor = "IJiami"
    confidence = "high"
    absorption_id = "41"
  strings:
    $a = "libexec.so"
    $b = "libexecmain.so"
    $c = "assets/ijiami.ajm"
  condition: any of them
}

rule shell_ijiami_entry {
  meta:
    target = "packer"
    vendor = "IJiami"
    confidence = "medium"
    absorption_id = "41"
  strings:
    $a = "s/s/s/NApplication"
  condition: $a
}

rule shell_bangcle {
  meta:
    target = "packer"
    vendor = "Bangcle SecShell"
    confidence = "high"
    absorption_id = "41"
  strings:
    $a = "libsecexe.so"
    $b = "libsecmain.so"
    $c = "com/secneo/apkwrapper"
  condition: any of them
}

rule shell_naga_ali {
  meta:
    target = "packer"
    vendor = "Alibaba Jaq"
    confidence = "medium"
    absorption_id = "41"
  strings:
    $a = "libmobisec.so"
    $b = "libsgmain.so"
  condition: any of them
}

rule shell_baidu_jiagu {
  meta:
    target = "packer"
    vendor = "Baidu Jiagu"
    confidence = "medium"
    absorption_id = "41"
  strings:
    $a = "libbaiduprotect.so"
    $b = "baiduprotect" ascii nocase
  condition: any of them
}

rule shell_dex_shell_method {
  meta:
    target = "packer"
    vendor = "generic"
    confidence = "medium"
    absorption_id = "41"
  strings:
    $a = "Ldalvik/system/DexClassLoader;" ascii
    $b = "Ldalvik/system/InMemoryDexClassLoader;" ascii
    $c = "loadDex" ascii
  condition: $a and ($b or $c)
}

rule shell_dex_no_body {
  meta:
    target = "packer"
    vendor = "generic VMP/extract-shell"
    confidence = "low"
    absorption_id = "41"
  strings:
    $a = { 64 65 78 0A 30 33 35 00 }
  condition: $a at 0
}

rule obf_name_scramble {
  meta:
    target = "obfuscator"
    vendor = "generic ProGuard-like"
    confidence = "low"
    absorption_id = "41"
  strings:
    $a = "La/a/a;" ascii
    $b = "La/a/b;" ascii
    $c = "La/b/a;" ascii
  condition: 2 of them
}
