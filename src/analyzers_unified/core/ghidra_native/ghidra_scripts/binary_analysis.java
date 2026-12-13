//Ghidra标准二进制分析脚本
//@category Binary Analysis
//@author Innora-Sentinel
//@description 标准二进制分析脚本，提供基础分析功能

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

public class BinaryAnalysis extends GhidraScript {

    private JsonObject results = new JsonObject();
    private Gson gson = new GsonBuilder().setPrettyPrinting().create();

    @Override
    public void run() throws Exception {
        println("开始标准二进制分析...");

        // 基本程序信息
        analyzeProgramInfo();

        // 函数分析
        analyzeFunctions();

        // 字符串分析
        analyzeStrings();

        // 导入导出分析
        analyzeImportsExports();

        // 保存结果
        saveResults();

        println("标准二进制分析完成");
    }

    private void analyzeProgramInfo() {
        JsonObject programInfo = new JsonObject();
        programInfo.addProperty("name", currentProgram.getName());
        programInfo.addProperty("language", currentProgram.getLanguageID().toString());
        programInfo.addProperty("compiler", currentProgram.getCompiler());
        results.add("program_info", programInfo);
    }

    private void analyzeFunctions() {
        JsonArray functionsArray = new JsonArray();
        FunctionManager functionManager = currentProgram.getFunctionManager();
        FunctionIterator functions = functionManager.getFunctions(true);

        int count = 0;
        while (functions.hasNext() && count < 500) {
            Function function = functions.next();
            JsonObject functionObj = new JsonObject();
            functionObj.addProperty("name", function.getName());
            functionObj.addProperty("entry_point", function.getEntryPoint().toString());
            functionObj.addProperty("size", function.getBody().getNumAddresses());
            functionsArray.add(functionObj);
            count++;
        }

        results.add("functions", functionsArray);
    }

    private void analyzeStrings() {
        JsonArray stringsArray = new JsonArray();
        // 字符串分析实现
        results.add("strings", stringsArray);
    }

    private void analyzeImportsExports() {
        JsonArray importsArray = new JsonArray();
        JsonArray exportsArray = new JsonArray();
        // 导入导出分析实现
        results.add("imports", importsArray);
        results.add("exports", exportsArray);
    }

    private void saveResults() throws Exception {
        String outputPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "ghidra_analysis_result.json";
        Files.write(Paths.get(outputPath), gson.toJson(results).getBytes());
        println("结果保存到: " + outputPath);
    }
}
