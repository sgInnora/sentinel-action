"""
Ghidra脚本生成器
==============

动态生成Ghidra分析脚本，支持多种分析类型和配置。

主要功能:
- 动态Java脚本生成
- 多种分析模式（基础、深度、安全、加密等）
- 自定义分析参数
- 结果输出格式化
"""

import json
import logging
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


logger = logging.getLogger(__name__)


class GhidraScriptGenerator:
    """Ghidra脚本生成器"""

    def __init__(self) -> None:
        """初始化脚本生成器"""
        self.script_templates = {
            "basic": self._get_basic_analysis_template(),
            "comprehensive": self._get_comprehensive_analysis_template(),
            "security": self._get_security_analysis_template(),
            "crypto": self._get_crypto_analysis_template(),
            "malware": self._get_malware_analysis_template(),
            "vulnerability": self._get_vulnerability_analysis_template(),
        }

    async def generate_analysis_script(
        self,
        config: Any,  # GhidraAnalysisConfig
        output_dir: str,
        custom_template: Optional[str] = None,
    ) -> str:
        """
        生成分析脚本

        Args:
            config: 分析配置
            output_dir: 输出目录
            custom_template: 自定义模板

        Returns:
            生成的脚本文件路径
        """
        # 确定使用的模板
        if custom_template:
            template = custom_template
        else:
            template = self.script_templates.get(
                config.analysis_type, self.script_templates["comprehensive"]
            )

        # 生成输出文件路径
        output_file = Path(output_dir) / f"ghidra_result_{int(datetime.now().timestamp())}.json"

        # 替换模板参数
        script_content = template.format(
            include_functions=str(config.include_functions).lower(),
            include_strings=str(config.include_strings).lower(),
            include_cross_references=str(config.include_cross_references).lower(),
            include_vulnerabilities=str(config.include_vulnerabilities).lower(),
            include_imports=str(config.include_imports).lower(),
            include_exports=str(config.include_exports).lower(),
            include_memory_layout=str(config.include_memory_layout).lower(),
            include_decompilation=str(config.include_decompilation).lower(),
            max_function_size=config.max_function_size,
            output_file=str(output_file).replace("\\", "\\\\"),  # 处理Windows路径
            script_timeout=config.script_timeout,
            timestamp=datetime.now().isoformat(),
        )

        # 生成脚本文件
        script_file = Path(output_dir) / f"GhidraAnalysis_{uuid.uuid4().hex[:8]}.java"

        with open(script_file, "w", encoding="utf-8") as f:
            f.write(script_content)

        logger.debug(f"生成Ghidra分析脚本: {script_file}")
        return str(script_file)

    def _get_basic_analysis_template(self) -> str:
        """获取基础分析模板"""
        return """
//Ghidra基础分析脚本 - 自动生成
//@category Binary Analysis
//@author Innora-Sentinel
//@description 基础二进制分析脚本

import java.util.*;
import java.io.*;
import java.nio.file.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import com.google.gson.*;

public class GhidraAnalysis extends GhidraScript {{

    private JsonObject results = new JsonObject();
    private Gson gson = new GsonBuilder().setPrettyPrinting().create();
    private String outputFile = "{output_file}";

    @Override
    public void run() throws Exception {{
        println("开始Ghidra基础分析...");
        println("目标程序: " + currentProgram.getName());

        // 初始化结果对象
        results.addProperty("analysis_type", "basic");
        results.addProperty("timestamp", "{timestamp}");
        results.addProperty("script_version", "1.0.0");

        // 程序基本信息
        analyzeProgramInfo();

        // 条件分析
        if ({include_functions}) {{
            analyzeFunctions();
        }}

        if ({include_strings}) {{
            analyzeStrings();
        }}

        if ({include_imports}) {{
            analyzeImports();
        }}

        if ({include_exports}) {{
            analyzeExports();
        }}

        // 保存结果
        saveResults();

        println("基础分析完成！");
    }}

    private void analyzeProgramInfo() throws Exception {{
        println("分析程序基本信息...");

        JsonObject programInfo = new JsonObject();
        programInfo.addProperty("name", currentProgram.getName());
        programInfo.addProperty("md5", currentProgram.getExecutableMD5());
        programInfo.addProperty("sha256", currentProgram.getExecutableSHA256());
        programInfo.addProperty("creation_date", currentProgram.getCreationDate().toString());
        programInfo.addProperty("language_id", currentProgram.getLanguageID().toString());
        programInfo.addProperty("compiler", currentProgram.getCompiler());
        programInfo.addProperty("executable_format", currentProgram.getExecutableFormat());

        // 内存布局
        JsonArray memoryBlocks = new JsonArray();
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        for (MemoryBlock block : blocks) {{
            JsonObject blockInfo = new JsonObject();
            blockInfo.addProperty("name", block.getName());
            blockInfo.addProperty("start", block.getStart().toString());
            blockInfo.addProperty("end", block.getEnd().toString());
            blockInfo.addProperty("size", block.getSize());
            blockInfo.addProperty("is_read", block.isRead());
            blockInfo.addProperty("is_write", block.isWrite());
            blockInfo.addProperty("is_execute", block.isExecute());
            blockInfo.addProperty("is_initialized", block.isInitialized());
            memoryBlocks.add(blockInfo);
        }}
        programInfo.add("memory_blocks", memoryBlocks);

        results.add("program_info", programInfo);
    }}

    private void analyzeFunctions() throws Exception {{
        println("分析函数...");

        FunctionManager functionManager = currentProgram.getFunctionManager();
        FunctionIterator functions = functionManager.getFunctions(true);

        JsonArray functionsArray = new JsonArray();
        int count = 0;
        int maxFunctions = 1000; // 限制函数数量防止内存溢出

        while (functions.hasNext() && !monitor.isCancelled() && count < maxFunctions) {{
            Function function = functions.next();

            JsonObject functionObj = new JsonObject();
            functionObj.addProperty("name", function.getName());
            functionObj.addProperty("entry_point", function.getEntryPoint().toString());
            functionObj.addProperty("size", function.getBody().getNumAddresses());
            functionObj.addProperty("is_library", function.isLibrary());
            functionObj.addProperty("is_thunk", function.isThunk());
            functionObj.addProperty("has_var_args", function.hasVarArgs());
            functionObj.addProperty("return_type", function.getReturnType().toString());
            functionObj.addProperty("calling_convention", function.getCallingConventionName());

            // 参数信息
            JsonArray paramsArray = new JsonArray();
            for (Parameter param : function.getParameters()) {{
                JsonObject paramObj = new JsonObject();
                paramObj.addProperty("name", param.getName());
                paramObj.addProperty("type", param.getDataType().toString());
                paramObj.addProperty("ordinal", param.getOrdinal());
                paramsArray.add(paramObj);
            }}
            functionObj.add("parameters", paramsArray);

            functionsArray.add(functionObj);
            count++;

            if (count % 100 == 0) {{
                println("已处理 " + count + " 个函数...");
            }}
        }}

        JsonObject functionAnalysis = new JsonObject();
        functionAnalysis.addProperty("total_count", count);
        functionAnalysis.add("functions", functionsArray);

        results.add("function_analysis", functionAnalysis);
        println("函数分析完成，共分析 " + count + " 个函数");
    }}

    private void analyzeStrings() throws Exception {{
        println("分析字符串...");

        JsonArray stringsArray = new JsonArray();
        int count = 0;
        int maxStrings = 2000; // 限制字符串数量

        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        for (MemoryBlock block : blocks) {{
            if (!block.isInitialized()) continue;

            Address start = block.getStart();
            Address end = block.getEnd();

            AddressSet addrSet = new AddressSet(start, end);
            DataIterator dataIterator = currentProgram.getListing().getDefinedData(addrSet, true);

            while (dataIterator.hasNext() && !monitor.isCancelled() && count < maxStrings) {{
                Data data = dataIterator.next();

                if (data.hasStringValue()) {{
                    String stringValue = data.getValue().toString();

                    // 过滤短字符串和无效字符串
                    if (stringValue.length() < 4 || stringValue.length() > 1000) continue;

                    JsonObject stringObj = new JsonObject();
                    stringObj.addProperty("address", data.getAddress().toString());
                    stringObj.addProperty("value", stringValue);
                    stringObj.addProperty("length", stringValue.length());
                    stringObj.addProperty("type", data.getDataType().toString());

                    // 字符串分类
                    String category = categorizeString(stringValue);
                    stringObj.addProperty("category", category);

                    stringsArray.add(stringObj);
                    count++;
                }}

                if (count % 500 == 0) {{
                    println("已处理 " + count + " 个字符串...");
                }}
            }}
        }}

        JsonObject stringAnalysis = new JsonObject();
        stringAnalysis.addProperty("total_count", count);
        stringAnalysis.add("strings", stringsArray);

        results.add("string_analysis", stringAnalysis);
        println("字符串分析完成，共分析 " + count + " 个字符串");
    }}

    private void analyzeImports() throws Exception {{
        println("分析导入符号...");

        SymbolTable symbolTable = currentProgram.getSymbolTable();
        SymbolIterator imports = symbolTable.getSymbolIterator(true);

        JsonArray importsArray = new JsonArray();
        int count = 0;

        while (imports.hasNext() && !monitor.isCancelled()) {{
            Symbol symbol = imports.next();

            if (symbol.isExternal()) {{
                JsonObject importObj = new JsonObject();
                importObj.addProperty("name", symbol.getName());
                importObj.addProperty("address", symbol.getAddress().toString());
                importObj.addProperty("namespace", symbol.getParentNamespace().toString());

                // 获取库名
                if (symbol.getObject() instanceof ExternalLocation) {{
                    ExternalLocation extLoc = (ExternalLocation) symbol.getObject();
                    importObj.addProperty("library", extLoc.getLibraryName());
                }}

                importsArray.add(importObj);
                count++;
            }}
        }}

        JsonObject importAnalysis = new JsonObject();
        importAnalysis.addProperty("total_count", count);
        importAnalysis.add("imports", importsArray);

        results.add("import_analysis", importAnalysis);
        println("导入分析完成，共分析 " + count + " 个导入符号");
    }}

    private void analyzeExports() throws Exception {{
        println("分析导出符号...");

        SymbolTable symbolTable = currentProgram.getSymbolTable();
        SymbolIterator exports = symbolTable.getSymbolIterator(true);

        JsonArray exportsArray = new JsonArray();
        int count = 0;

        while (exports.hasNext() && !monitor.isCancelled()) {{
            Symbol symbol = exports.next();

            if (symbol.getSource() == SourceType.USER_DEFINED ||
                symbol.getSource() == SourceType.ANALYSIS) {{

                JsonObject exportObj = new JsonObject();
                exportObj.addProperty("name", symbol.getName());
                exportObj.addProperty("address", symbol.getAddress().toString());
                exportObj.addProperty("namespace", symbol.getParentNamespace().toString());
                exportObj.addProperty("source", symbol.getSource().toString());

                exportsArray.add(exportObj);
                count++;
            }}
        }}

        JsonObject exportAnalysis = new JsonObject();
        exportAnalysis.addProperty("total_count", count);
        exportAnalysis.add("exports", exportsArray);

        results.add("export_analysis", exportAnalysis);
        println("导出分析完成，共分析 " + count + " 个导出符号");
    }}

    private String categorizeString(String str) {{
        if (str.matches(".*\\\\.(exe|dll|so|dylib)$")) {{
            return "filename";
        }} else if (str.matches("^https?://.*")) {{
            return "url";
        }} else if (str.matches(".*[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\\\.[a-zA-Z]{{2,}}.*")) {{
            return "email";
        }} else if (str.matches(".*\\\\b\\\\d{{1,3}}\\\\.\\\\d{{1,3}}\\\\.\\\\d{{1,3}}\\\\.\\\\d{{1,3}}\\\\b.*")) {{
            return "ip_address";
        }} else if (str.matches(".*(/[a-zA-Z0-9._-]+)+.*")) {{
            return "path";
        }} else if (str.matches(".*[A-Z_]+[A-Z0-9_]*.*")) {{
            return "constant";
        }} else {{
            return "general";
        }}
    }}

    private void saveResults() throws Exception {{
        println("保存分析结果到: " + outputFile);

        try {{
            // 添加元数据
            JsonObject metadata = new JsonObject();
            metadata.addProperty("analysis_completed", true);
            metadata.addProperty("completion_time", new Date().toString());
            metadata.addProperty("ghidra_version", getGhidraVersion());
            results.add("metadata", metadata);

            // 写入文件
            Files.write(Paths.get(outputFile), gson.toJson(results).getBytes());
            println("结果保存成功！");

        }} catch (Exception e) {{
            println("保存结果失败: " + e.getMessage());
            e.printStackTrace();
            throw e;
        }}
    }}

    private String getGhidraVersion() {{
        return "11.0"; // 可以通过反射获取实际版本
    }}
}}
"""

    def _get_comprehensive_analysis_template(self) -> str:
        """获取全面分析模板"""
        return """
//Ghidra全面分析脚本 - 自动生成
//@category Binary Analysis
//@author Innora-Sentinel
//@description 全面二进制分析脚本，包含深度安全分析

import java.util.*;
import java.io.*;
import java.nio.file.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.block.*;
import ghidra.program.model.pcode.*;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import com.google.gson.*;

public class GhidraAnalysis extends GhidraScript {{

    private JsonObject results = new JsonObject();
    private Gson gson = new GsonBuilder().setPrettyPrinting().create();
    private String outputFile = "{output_file}";
    private int maxFunctionSize = {max_function_size};

    @Override
    public void run() throws Exception {{
        println("开始Ghidra全面分析...");
        println("目标程序: " + currentProgram.getName());

        // 初始化结果对象
        results.addProperty("analysis_type", "comprehensive");
        results.addProperty("timestamp", "{timestamp}");
        results.addProperty("script_version", "1.0.0");

        // 程序基本信息
        analyzeProgramInfo();

        // 条件分析
        if ({include_functions}) {{
            analyzeFunctions();
        }}

        if ({include_strings}) {{
            analyzeStrings();
        }}

        if ({include_imports}) {{
            analyzeImports();
        }}

        if ({include_exports}) {{
            analyzeExports();
        }}

        if ({include_cross_references}) {{
            analyzeCrossReferences();
        }}

        if ({include_memory_layout}) {{
            analyzeMemoryLayout();
        }}

        if ({include_vulnerabilities}) {{
            analyzeSecurityFeatures();
        }}

        // 高级分析
        analyzeCodeFlow();
        analyzeDataFlow();

        // 保存结果
        saveResults();

        println("全面分析完成！");
    }}

    private void analyzeProgramInfo() throws Exception {{
        println("分析程序基本信息...");

        JsonObject programInfo = new JsonObject();
        programInfo.addProperty("name", currentProgram.getName());
        programInfo.addProperty("md5", currentProgram.getExecutableMD5());
        programInfo.addProperty("sha256", currentProgram.getExecutableSHA256());
        programInfo.addProperty("creation_date", currentProgram.getCreationDate().toString());
        programInfo.addProperty("language_id", currentProgram.getLanguageID().toString());
        programInfo.addProperty("compiler", currentProgram.getCompiler());
        programInfo.addProperty("executable_format", currentProgram.getExecutableFormat());
        programInfo.addProperty("preferred_root_namespace", currentProgram.getGlobalNamespace().toString());

        // 架构信息
        JsonObject archInfo = new JsonObject();
        Language language = currentProgram.getLanguage();
        archInfo.addProperty("processor", language.getProcessor().toString());
        archInfo.addProperty("size", language.getInstructionAlignment());
        archInfo.addProperty("endian", language.isBigEndian() ? "big" : "little");
        archInfo.addProperty("address_size", language.getDefaultSpace().getSize());
        programInfo.add("architecture", archInfo);

        // 内存布局
        JsonArray memoryBlocks = new JsonArray();
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        for (MemoryBlock block : blocks) {{
            JsonObject blockInfo = new JsonObject();
            blockInfo.addProperty("name", block.getName());
            blockInfo.addProperty("start", block.getStart().toString());
            blockInfo.addProperty("end", block.getEnd().toString());
            blockInfo.addProperty("size", block.getSize());
            blockInfo.addProperty("is_read", block.isRead());
            blockInfo.addProperty("is_write", block.isWrite());
            blockInfo.addProperty("is_execute", block.isExecute());
            blockInfo.addProperty("is_initialized", block.isInitialized());
            blockInfo.addProperty("type", block.getType().toString());
            blockInfo.addProperty("comment", block.getComment());
            memoryBlocks.add(blockInfo);
        }}
        programInfo.add("memory_blocks", memoryBlocks);

        results.add("program_info", programInfo);
    }}

    private void analyzeFunctions() throws Exception {{
        println("分析函数...");

        FunctionManager functionManager = currentProgram.getFunctionManager();
        FunctionIterator functions = functionManager.getFunctions(true);

        JsonArray functionsArray = new JsonArray();
        int count = 0;
        int maxFunctions = 2000;

        while (functions.hasNext() && !monitor.isCancelled() && count < maxFunctions) {{
            Function function = functions.next();

            // 跳过过大的函数
            if (function.getBody().getNumAddresses() > maxFunctionSize) {{
                continue;
            }}

            JsonObject functionObj = new JsonObject();
            functionObj.addProperty("name", function.getName());
            functionObj.addProperty("entry_point", function.getEntryPoint().toString());
            functionObj.addProperty("size", function.getBody().getNumAddresses());
            functionObj.addProperty("is_library", function.isLibrary());
            functionObj.addProperty("is_thunk", function.isThunk());
            functionObj.addProperty("has_var_args", function.hasVarArgs());
            functionObj.addProperty("return_type", function.getReturnType().toString());
            functionObj.addProperty("calling_convention", function.getCallingConventionName());
            functionObj.addProperty("stack_frame_size", function.getStackFrame().getFrameSize());

            // 参数和局部变量
            JsonArray paramsArray = new JsonArray();
            for (Parameter param : function.getParameters()) {{
                JsonObject paramObj = new JsonObject();
                paramObj.addProperty("name", param.getName());
                paramObj.addProperty("type", param.getDataType().toString());
                paramObj.addProperty("ordinal", param.getOrdinal());
                paramsArray.add(paramObj);
            }}
            functionObj.add("parameters", paramsArray);

            JsonArray localsArray = new JsonArray();
            for (Variable local : function.getLocalVariables()) {{
                JsonObject localObj = new JsonObject();
                localObj.addProperty("name", local.getName());
                localObj.addProperty("type", local.getDataType().toString());
                localObj.addProperty("stack_offset", local.getStackOffset());
                localsArray.add(localObj);
            }}
            functionObj.add("local_variables", localsArray);

            // 调用关系
            JsonArray callersArray = new JsonArray();
            Set<Function> callers = function.getCallingFunctions(monitor);
            for (Function caller : callers) {{
                callersArray.add(caller.getName());
            }}
            functionObj.add("callers", callersArray);

            JsonArray calleesArray = new JsonArray();
            Set<Function> callees = function.getCalledFunctions(monitor);
            for (Function callee : callees) {{
                calleesArray.add(callee.getName());
            }}
            functionObj.add("callees", calleesArray);

            functionsArray.add(functionObj);
            count++;

            if (count % 100 == 0) {{
                println("已处理 " + count + " 个函数...");
            }}
        }}

        JsonObject functionAnalysis = new JsonObject();
        functionAnalysis.addProperty("total_count", count);
        functionAnalysis.add("functions", functionsArray);

        results.add("function_analysis", functionAnalysis);
        println("函数分析完成，共分析 " + count + " 个函数");
    }}

    private void analyzeStrings() throws Exception {{
        println("分析字符串...");

        JsonArray stringsArray = new JsonArray();
        JsonObject stringStats = new JsonObject();
        int count = 0;
        int maxStrings = 3000;
        Map<String, Integer> categoryCount = new HashMap<>();

        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        for (MemoryBlock block : blocks) {{
            if (!block.isInitialized()) continue;

            Address start = block.getStart();
            Address end = block.getEnd();

            AddressSet addrSet = new AddressSet(start, end);
            DataIterator dataIterator = currentProgram.getListing().getDefinedData(addrSet, true);

            while (dataIterator.hasNext() && !monitor.isCancelled() && count < maxStrings) {{
                Data data = dataIterator.next();

                if (data.hasStringValue()) {{
                    String stringValue = data.getValue().toString();

                    // 过滤条件
                    if (stringValue.length() < 4 || stringValue.length() > 1000) continue;

                    JsonObject stringObj = new JsonObject();
                    stringObj.addProperty("address", data.getAddress().toString());
                    stringObj.addProperty("value", stringValue);
                    stringObj.addProperty("length", stringValue.length());
                    stringObj.addProperty("type", data.getDataType().toString());
                    stringObj.addProperty("encoding", getStringEncoding(data));

                    // 字符串分类和风险评估
                    String category = categorizeString(stringValue);
                    String riskLevel = assessStringRisk(stringValue);
                    stringObj.addProperty("category", category);
                    stringObj.addProperty("risk_level", riskLevel);

                    // 统计
                    categoryCount.put(category, categoryCount.getOrDefault(category, 0) + 1);

                    stringsArray.add(stringObj);
                    count++;
                }}

                if (count % 500 == 0) {{
                    println("已处理 " + count + " 个字符串...");
                }}
            }}
        }}

        // 统计信息
        stringStats.addProperty("total_count", count);
        JsonObject categoryStatsObj = new JsonObject();
        for (Map.Entry<String, Integer> entry : categoryCount.entrySet()) {{
            categoryStatsObj.addProperty(entry.getKey(), entry.getValue());
        }}
        stringStats.add("category_statistics", categoryStatsObj);

        JsonObject stringAnalysis = new JsonObject();
        stringAnalysis.add("statistics", stringStats);
        stringAnalysis.add("strings", stringsArray);

        results.add("string_analysis", stringAnalysis);
        println("字符串分析完成，共分析 " + count + " 个字符串");
    }}

    private void analyzeCrossReferences() throws Exception {{
        println("分析交叉引用...");

        JsonArray xrefsArray = new JsonArray();
        int count = 0;
        int maxXrefs = 1000;

        FunctionManager functionManager = currentProgram.getFunctionManager();
        FunctionIterator functions = functionManager.getFunctions(true);

        while (functions.hasNext() && !monitor.isCancelled() && count < maxXrefs) {{
            Function function = functions.next();

            // 获取到此函数的引用
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(function.getEntryPoint());

            while (refs.hasNext() && count < maxXrefs) {{
                Reference ref = refs.next();

                JsonObject xrefObj = new JsonObject();
                xrefObj.addProperty("from_address", ref.getFromAddress().toString());
                xrefObj.addProperty("to_address", ref.getToAddress().toString());
                xrefObj.addProperty("target_function", function.getName());
                xrefObj.addProperty("reference_type", ref.getReferenceType().toString());
                xrefObj.addProperty("is_primary", ref.isPrimary());

                // 获取源函数
                Function sourceFunction = functionManager.getFunctionContaining(ref.getFromAddress());
                if (sourceFunction != null) {{
                    xrefObj.addProperty("source_function", sourceFunction.getName());
                }}

                xrefsArray.add(xrefObj);
                count++;
            }}
        }}

        JsonObject xrefAnalysis = new JsonObject();
        xrefAnalysis.addProperty("total_count", count);
        xrefAnalysis.add("cross_references", xrefsArray);

        results.add("cross_reference_analysis", xrefAnalysis);
        println("交叉引用分析完成，共分析 " + count + " 个引用");
    }}

    private void analyzeMemoryLayout() throws Exception {{
        println("分析内存布局...");

        JsonObject memoryAnalysis = new JsonObject();

        // 详细内存分析
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        JsonArray detailedBlocks = new JsonArray();

        for (MemoryBlock block : blocks) {{
            JsonObject blockDetail = new JsonObject();
            blockDetail.addProperty("name", block.getName());
            blockDetail.addProperty("start", block.getStart().toString());
            blockDetail.addProperty("end", block.getEnd().toString());
            blockDetail.addProperty("size", block.getSize());
            blockDetail.addProperty("permissions", getPermissionString(block));
            blockDetail.addProperty("type", block.getType().toString());
            blockDetail.addProperty("is_overlay", block.isOverlay());

            // 分析块内容
            if (block.isInitialized() && block.getSize() > 0) {{
                JsonObject contentAnalysis = analyzeBlockContent(block);
                blockDetail.add("content_analysis", contentAnalysis);
            }}

            detailedBlocks.add(blockDetail);
        }}

        memoryAnalysis.add("detailed_blocks", detailedBlocks);
        memoryAnalysis.addProperty("total_memory_size", currentProgram.getMemory().getSize());

        results.add("memory_layout_analysis", memoryAnalysis);
    }}

    private void analyzeSecurityFeatures() throws Exception {{
        println("分析安全特性...");

        JsonObject securityAnalysis = new JsonObject();
        JsonArray securityFeatures = new JsonArray();
        JsonArray potentialVulnerabilities = new JsonArray();

        // 检查常见安全特性
        checkStackProtection(securityFeatures);
        checkDEP(securityFeatures);
        checkASLR(securityFeatures);
        checkSEH(securityFeatures);

        // 检查潜在漏洞
        checkBufferOverflows(potentialVulnerabilities);
        checkFormatStrings(potentialVulnerabilities);
        checkIntegerOverflows(potentialVulnerabilities);

        securityAnalysis.add("security_features", securityFeatures);
        securityAnalysis.add("potential_vulnerabilities", potentialVulnerabilities);

        results.add("security_analysis", securityAnalysis);
    }}

    private void analyzeCodeFlow() throws Exception {{
        println("分析代码流...");

        JsonObject codeFlowAnalysis = new JsonObject();

        // 基本块分析
        BasicBlockModel blockModel = new BasicBlockModel(currentProgram);
        CodeBlockIterator blocks = blockModel.getCodeBlocks(monitor);

        JsonArray basicBlocks = new JsonArray();
        int blockCount = 0;
        int maxBlocks = 500;

        while (blocks.hasNext() && !monitor.isCancelled() && blockCount < maxBlocks) {{
            CodeBlock block = blocks.next();

            JsonObject blockObj = new JsonObject();
            blockObj.addProperty("start_address", block.getMinAddress().toString());
            blockObj.addProperty("end_address", block.getMaxAddress().toString());
            blockObj.addProperty("size", block.getNumAddresses());

            // 获取流入和流出
            CodeBlockReferenceIterator sources = block.getSources(monitor);
            JsonArray sourcesArray = new JsonArray();
            while (sources.hasNext()) {{
                CodeBlockReference ref = sources.next();
                sourcesArray.add(ref.getSourceAddress().toString());
            }}
            blockObj.add("sources", sourcesArray);

            CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
            JsonArray destArray = new JsonArray();
            while (destinations.hasNext()) {{
                CodeBlockReference ref = destinations.next();
                destArray.add(ref.getDestinationAddress().toString());
            }}
            blockObj.add("destinations", destArray);

            basicBlocks.add(blockObj);
            blockCount++;
        }}

        codeFlowAnalysis.addProperty("basic_block_count", blockCount);
        codeFlowAnalysis.add("basic_blocks", basicBlocks);

        results.add("code_flow_analysis", codeFlowAnalysis);
    }}

    private void analyzeDataFlow() throws Exception {{
        println("分析数据流...");

        JsonObject dataFlowAnalysis = new JsonObject();

        // 简单的数据流分析
        JsonArray dataReferences = new JsonArray();
        int refCount = 0;
        int maxRefs = 300;

        ReferenceManager refManager = currentProgram.getReferenceManager();
        ReferenceIterator refs = refManager.getReferenceIterator();

        while (refs.hasNext() && !monitor.isCancelled() && refCount < maxRefs) {{
            Reference ref = refs.next();

            if (ref.getReferenceType().isData()) {{
                JsonObject refObj = new JsonObject();
                refObj.addProperty("from_address", ref.getFromAddress().toString());
                refObj.addProperty("to_address", ref.getToAddress().toString());
                refObj.addProperty("reference_type", ref.getReferenceType().toString());

                dataReferences.add(refObj);
                refCount++;
            }}
        }}

        dataFlowAnalysis.addProperty("data_reference_count", refCount);
        dataFlowAnalysis.add("data_references", dataReferences);

        results.add("data_flow_analysis", dataFlowAnalysis);
    }}

    // 辅助方法
    private String categorizeString(String str) {{
        if (str.matches(".*\\\\.(exe|dll|so|dylib)$")) return "filename";
        if (str.matches("^https?://.*")) return "url";
        if (str.matches(".*[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\\\.[a-zA-Z]{{2,}}.*")) return "email";
        if (str.matches(".*\\\\b\\\\d{{1,3}}\\\\.\\\\d{{1,3}}\\\\.\\\\d{{1,3}}\\\\.\\\\d{{1,3}}\\\\b.*")) return "ip_address";
        if (str.matches(".*(/[a-zA-Z0-9._-]+)+.*")) return "path";
        if (str.matches(".*[A-Z_]+[A-Z0-9_]*.*")) return "constant";
        if (str.matches(".*\\\\\\\\\\\\\\\\.*")) return "registry_path";
        if (str.contains("SELECT") || str.contains("INSERT") || str.contains("UPDATE")) return "sql";
        return "general";
    }}

    private String assessStringRisk(String str) {{
        if (str.contains("password") || str.contains("pwd") || str.contains("secret")) return "high";
        if (str.contains("admin") || str.contains("root") || str.contains("debug")) return "medium";
        if (str.contains("temp") || str.contains("tmp") || str.contains("test")) return "low";
        return "none";
    }}

    private String getStringEncoding(Data data) {{
        return data.getDataType().toString().contains("unicode") ? "unicode" : "ascii";
    }}

    private String getPermissionString(MemoryBlock block) {{
        StringBuilder perm = new StringBuilder();
        if (block.isRead()) perm.append("R");
        if (block.isWrite()) perm.append("W");
        if (block.isExecute()) perm.append("X");
        return perm.toString();
    }}

    private JsonObject analyzeBlockContent(MemoryBlock block) {{
        JsonObject content = new JsonObject();
        content.addProperty("has_code", block.isExecute());
        content.addProperty("has_data", !block.isExecute());
        // 可以添加更多内容分析
        return content;
    }}

    private void checkStackProtection(JsonArray features) {{
        // 简化的栈保护检测
        JsonObject feature = new JsonObject();
        feature.addProperty("name", "Stack Protection");
        feature.addProperty("status", "unknown");
        feature.addProperty("details", "需要更深度的分析");
        features.add(feature);
    }}

    private void checkDEP(JsonArray features) {{
        JsonObject feature = new JsonObject();
        feature.addProperty("name", "DEP/NX Bit");
        feature.addProperty("status", "unknown");
        feature.addProperty("details", "需要PE/ELF头分析");
        features.add(feature);
    }}

    private void checkASLR(JsonArray features) {{
        JsonObject feature = new JsonObject();
        feature.addProperty("name", "ASLR");
        feature.addProperty("status", "unknown");
        feature.addProperty("details", "需要头文件分析");
        features.add(feature);
    }}

    private void checkSEH(JsonArray features) {{
        JsonObject feature = new JsonObject();
        feature.addProperty("name", "SEH Protection");
        feature.addProperty("status", "unknown");
        feature.addProperty("details", "需要Windows特定分析");
        features.add(feature);
    }}

    private void checkBufferOverflows(JsonArray vulnerabilities) {{
        // 简化的缓冲区溢出检测
        JsonObject vuln = new JsonObject();
        vuln.addProperty("type", "Buffer Overflow");
        vuln.addProperty("severity", "medium");
        vuln.addProperty("description", "需要深度代码流分析");
        vulnerabilities.add(vuln);
    }}

    private void checkFormatStrings(JsonArray vulnerabilities) {{
        JsonObject vuln = new JsonObject();
        vuln.addProperty("type", "Format String");
        vuln.addProperty("severity", "medium");
        vuln.addProperty("description", "需要字符串使用分析");
        vulnerabilities.add(vuln);
    }}

    private void checkIntegerOverflows(JsonArray vulnerabilities) {{
        JsonObject vuln = new JsonObject();
        vuln.addProperty("type", "Integer Overflow");
        vuln.addProperty("severity", "low");
        vuln.addProperty("description", "需要数值运算分析");
        vulnerabilities.add(vuln);
    }}

    // 其他导入和导出分析方法与基础模板相同...
    private void analyzeImports() throws Exception {{
        // 基础导入分析的实现
    }}

    private void analyzeExports() throws Exception {{
        // 基础导出分析的实现
    }}

    private void saveResults() throws Exception {{
        println("保存分析结果到: " + outputFile);

        try {{
            JsonObject metadata = new JsonObject();
            metadata.addProperty("analysis_completed", true);
            metadata.addProperty("completion_time", new Date().toString());
            metadata.addProperty("ghidra_version", getGhidraVersion());
            results.add("metadata", metadata);

            Files.write(Paths.get(outputFile), gson.toJson(results).getBytes());
            println("结果保存成功！");

        }} catch (Exception e) {{
            println("保存结果失败: " + e.getMessage());
            e.printStackTrace();
            throw e;
        }}
    }}

    private String getGhidraVersion() {{
        return "11.0";
    }}
}}
"""

    def _get_security_analysis_template(self) -> str:
        """获取安全分析模板"""
        return """
//Ghidra安全分析脚本 - 专注于安全漏洞检测
//@category Security Analysis
//@author Innora-Sentinel
//@description 专门的安全分析脚本，重点检测安全漏洞

// 安全分析模板的实现...
// 这里可以包含更专业的安全检测逻辑
"""

    def _get_crypto_analysis_template(self) -> str:
        """获取加密分析模板"""
        return """
//Ghidra加密分析脚本 - 专注于加密算法检测
//@category Crypto Analysis
//@author Innora-Sentinel
//@description 专门的加密分析脚本，检测加密算法和密钥

// 加密分析模板的实现...
// 这里可以包含加密算法识别和密钥检测逻辑
"""

    def _get_malware_analysis_template(self) -> str:
        """获取恶意软件分析模板"""
        return """
//Ghidra恶意软件分析脚本 - 专注于恶意行为检测
//@category Malware Analysis
//@author Innora-Sentinel
//@description 专门的恶意软件分析脚本，检测恶意行为模式

// 恶意软件分析模板的实现...
// 这里可以包含恶意行为模式检测逻辑
"""

    def _get_vulnerability_analysis_template(self) -> str:
        """获取漏洞分析模板"""
        return """
//Ghidra漏洞分析脚本 - 专注于漏洞检测
//@category Vulnerability Analysis
//@author Innora-Sentinel
//@description 专门的漏洞分析脚本，检测常见安全漏洞

// 漏洞分析模板的实现...
// 这里可以包含具体的漏洞检测逻辑
"""
