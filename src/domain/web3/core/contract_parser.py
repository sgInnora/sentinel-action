#!/usr/bin/env python3
"""
智能合约解析器

提供对各种智能合约语言的解析功能，提取AST、CFG等结构化信息，
为后续的安全分析提供基础。

作者: Claude
日期: 2025-04-12
"""

import json
import logging
import os
import subprocess
import tempfile
import uuid
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

from ..models import ContractLanguage, ContractModel


logger = logging.getLogger(__name__)


class ParserError(Exception):
    """解析器错误类"""

    pass


class ContractParser(ABC):
    """智能合约解析器抽象基类"""

    @abstractmethod
    def parse(
        self, contract_path: str, language: Optional[ContractLanguage] = None
    ) -> ContractModel:
        """
        解析智能合约

        Args:
            contract_path: 合约文件路径
            language: 合约语言类型，如果为None则自动检测

        Returns:
            解析后的合约模型

        Raises:
            ParserError: 解析过程中出错
        """
        pass

    @abstractmethod
    def extract_ast(self, contract_content: str, language: ContractLanguage) -> Dict[str, Any]:
        """
        提取抽象语法树

        Args:
            contract_content: 合约源代码
            language: 合约语言类型

        Returns:
            AST字典

        Raises:
            ParserError: 提取AST过程中出错
        """
        pass

    @abstractmethod
    def extract_cfg(self, ast: Dict[str, Any]) -> Dict[str, Any]:
        """
        构建控制流图

        Args:
            ast: 抽象语法树

        Returns:
            CFG字典

        Raises:
            ParserError: 构建CFG过程中出错
        """
        pass

    @abstractmethod
    def extract_dependencies(self, contract_model: ContractModel) -> List[str]:
        """
        提取合约依赖关系

        Args:
            contract_model: 合约模型

        Returns:
            依赖列表

        Raises:
            ParserError: 提取依赖过程中出错
        """
        pass


class SolidityParser(ContractParser):
    """Solidity智能合约解析器"""

    def __init__(self, solc_version: Optional[str] = None) -> None:
        """
        初始化解析器

        Args:
            solc_version: Solidity编译器版本，如果为None则使用默认版本
        """
        self.solc_version = solc_version
        self.solc_path = self._find_solc()

    def _find_solc(self) -> str:
        """
        寻找Solidity编译器路径

        Returns:
            编译器路径

        Raises:
            ParserError: 找不到编译器
        """
        # 先检查环境变量
        solc_path = os.environ.get("SOLC_PATH")
        if solc_path and os.path.exists(solc_path):
            return solc_path

        # 然后检查常见路径
        common_paths = [
            "solc",  # 在PATH中
            "/usr/bin/solc",
            "/usr/local/bin/solc",
            (
                os.path.expanduser("~/.solcx/solc-v" + self.solc_version)
                if self.solc_version
                else None
            ),
        ]

        for path in common_paths:
            if path and self._check_solc(path):
                return path

        # 最后尝试使用solcx安装
        try:
            import solcx

            if self.solc_version:
                solcx.install_solc(self.solc_version)
                return solcx.get_solc_path(self.solc_version)
            solcx.install_solc()
            return solcx.get_solc_path()
        except ImportError:
            logger.warning("未安装solcx库，无法自动安装Solidity编译器")
        except Exception as e:
            logger.warning(f"安装Solidity编译器失败: {e}")

        raise ParserError("找不到Solidity编译器，请安装或指定路径")

    def _check_solc(self, path: str) -> bool:
        """
        检查Solidity编译器是否可用

        Args:
            path: 编译器路径

        Returns:
            是否可用
        """
        try:
            result = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5)
            return result.returncode == 0
        except Exception:
            return False

    def parse(
        self, contract_path: str, language: Optional[ContractLanguage] = None
    ) -> ContractModel:
        """
        解析Solidity合约

        Args:
            contract_path: 合约文件路径
            language: 合约语言类型，如果为None则自动检测

        Returns:
            解析后的合约模型

        Raises:
            ParserError: 解析过程中出错
        """
        if language is not None and language != ContractLanguage.SOLIDITY:
            raise ParserError(f"不支持的语言类型: {language}")

        # 检查文件是否存在
        if not os.path.exists(contract_path):
            raise ParserError(f"合约文件不存在: {contract_path}")

        # 读取合约源代码
        try:
            with open(contract_path, encoding="utf-8") as f:
                source_code = f.read()
        except Exception as e:
            raise ParserError(f"读取合约文件失败: {e}")

        # 确定合约名称
        contract_name = os.path.basename(contract_path)
        if contract_name.endswith(".sol"):
            contract_name = contract_name[:-4]

        # 提取AST
        ast = self.extract_ast(source_code, ContractLanguage.SOLIDITY)

        # 创建合约模型
        contract_model = ContractModel(
            id=str(uuid.uuid4()),
            name=contract_name,
            language=ContractLanguage.SOLIDITY,
            source_code={contract_path: source_code},
            ast=ast,
        )

        # 提取编译器版本
        self._extract_compiler_version(contract_model, source_code)

        # 提取依赖
        dependencies = self.extract_dependencies(contract_model)
        contract_model.dependencies = {dep: "" for dep in dependencies}

        # 提取接口
        self._extract_interfaces(contract_model)

        # 尝试推断合约类型
        self._infer_contract_type(contract_model)

        return contract_model

    def extract_ast(self, contract_content: str, language: ContractLanguage) -> Dict[str, Any]:
        """
        提取Solidity抽象语法树

        Args:
            contract_content: 合约源代码
            language: 合约语言类型

        Returns:
            AST字典

        Raises:
            ParserError: 提取AST过程中出错
        """
        # 创建临时文件
        with tempfile.NamedTemporaryFile(
            suffix=".sol", mode="w+", encoding="utf-8", delete=False
        ) as temp_file:
            temp_file.write(contract_content)
            temp_file_path = temp_file.name

        try:
            # 使用solc获取AST
            cmd = [self.solc_path, "--ast-json", temp_file_path]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if result.returncode != 0:
                raise ParserError(f"生成AST失败: {result.stderr}")

            # 解析AST输出
            try:
                # solc的AST输出格式比较特殊，需要处理
                ast_output = result.stdout
                ast_json_start = ast_output.find("JSON AST (compact format):")

                if ast_json_start == -1:
                    raise ParserError("找不到AST输出")

                ast_json = ast_output[ast_json_start:].split("\n", 1)[1]
                return json.loads(ast_json)
            except json.JSONDecodeError as e:
                raise ParserError(f"解析AST JSON失败: {e}")
        finally:
            # 删除临时文件
            try:
                os.unlink(temp_file_path)
            except Exception:
                pass

    def extract_cfg(self, ast: Dict[str, Any]) -> Dict[str, Any]:
        """
        从AST构建控制流图

        Args:
            ast: 抽象语法树

        Returns:
            CFG字典

        Raises:
            ParserError: 构建CFG过程中出错
        """
        # 构建简单的CFG
        cfg = {"nodes": [], "edges": [], "functions": {}}

        # 提取函数
        if "nodes" in ast:
            for node in ast["nodes"]:
                if node.get("nodeType") == "FunctionDefinition":
                    function_name = node.get("name", "")
                    function_id = node.get("id", "")

                    # 创建函数节点
                    function_node = {"id": function_id, "type": "function", "name": function_name}
                    cfg["nodes"].append(function_node)

                    # 处理函数体
                    body = node.get("body", {})
                    if body and "statements" in body:
                        cfg["functions"][function_name] = self._process_function_body(
                            body, function_id
                        )

        return cfg

    def _process_function_body(self, body: Dict[str, Any], parent_id: str) -> Dict[str, Any]:
        """
        处理函数体，构建函数内的CFG

        Args:
            body: 函数体AST节点
            parent_id: 父节点ID

        Returns:
            函数CFG
        """
        function_cfg = {"nodes": [], "edges": []}

        prev_node_id = parent_id

        # 处理语句
        for statement in body.get("statements", []):
            node_id = statement.get("id", str(uuid.uuid4()))
            node_type = statement.get("nodeType", "")

            # 创建节点
            node = {"id": node_id, "type": node_type}
            function_cfg["nodes"].append(node)

            # 创建边
            if prev_node_id:
                edge = {"from": prev_node_id, "to": node_id, "type": "next"}
                function_cfg["edges"].append(edge)

            # 处理特殊语句类型
            if node_type == "IfStatement":
                self._process_if_statement(statement, node_id, function_cfg)
            elif node_type == "WhileStatement" or node_type == "ForStatement":
                self._process_loop_statement(statement, node_id, function_cfg)

            prev_node_id = node_id

        return function_cfg

    def _process_if_statement(
        self, statement: Dict[str, Any], parent_id: str, cfg: Dict[str, Any]
    ) -> None:
        """
        处理if语句

        Args:
            statement: if语句AST节点
            parent_id: 父节点ID
            cfg: CFG字典
        """
        # 处理true分支
        true_body = statement.get("trueBody", {})
        if true_body:
            true_id = str(uuid.uuid4())
            cfg["nodes"].append({"id": true_id, "type": "true_branch"})
            cfg["edges"].append({"from": parent_id, "to": true_id, "type": "true"})

            # 递归处理true分支内的语句
            if true_body.get("statements"):
                self._process_function_body(true_body, true_id)

        # 处理false分支
        false_body = statement.get("falseBody", {})
        if false_body:
            false_id = str(uuid.uuid4())
            cfg["nodes"].append({"id": false_id, "type": "false_branch"})
            cfg["edges"].append({"from": parent_id, "to": false_id, "type": "false"})

            # 递归处理false分支内的语句
            if false_body.get("statements"):
                self._process_function_body(false_body, false_id)

    def _process_loop_statement(
        self, statement: Dict[str, Any], parent_id: str, cfg: Dict[str, Any]
    ) -> None:
        """
        处理循环语句

        Args:
            statement: 循环语句AST节点
            parent_id: 父节点ID
            cfg: CFG字典
        """
        # 处理循环体
        body = statement.get("body", {})
        if body:
            body_id = str(uuid.uuid4())
            cfg["nodes"].append({"id": body_id, "type": "loop_body"})
            cfg["edges"].append({"from": parent_id, "to": body_id, "type": "loop"})

            # 递归处理循环体内的语句
            if body.get("statements"):
                self._process_function_body(body, body_id)

            # 添加循环返回边
            cfg["edges"].append({"from": body_id, "to": parent_id, "type": "loop_back"})

    def extract_dependencies(self, contract_model: ContractModel) -> List[str]:
        """
        提取合约依赖关系

        Args:
            contract_model: 合约模型

        Returns:
            依赖列表

        Raises:
            ParserError: 提取依赖过程中出错
        """
        dependencies = []

        # 遍历源代码提取import语句
        for file_path, source_code in contract_model.source_code.items():
            lines = source_code.split("\n")
            for line in lines:
                line = line.strip()
                if line.startswith("import "):
                    # 简单解析import语句
                    import_path = ""
                    if "from" in line:
                        # import {Symbol} from "path";
                        parts = line.split("from")
                        if len(parts) > 1:
                            import_part = parts[1].strip()
                            import_path = import_part.strip('"').strip("'").strip(";")
                    else:
                        # import "path";
                        import_part = line[7:].strip()
                        import_path = import_part.strip('"').strip("'").strip(";")

                    if import_path and import_path not in dependencies:
                        dependencies.append(import_path)

        return dependencies

    def _extract_compiler_version(self, contract_model: ContractModel, source_code: str) -> None:
        """
        提取编译器版本

        Args:
            contract_model: 合约模型
            source_code: 源代码
        """
        # 寻找pragma solidity语句
        lines = source_code.split("\n")
        for line in lines:
            line = line.strip()
            if line.startswith("pragma solidity"):
                # 提取版本信息
                version_part = line[16:].strip(";").strip()
                contract_model.compiler_version = version_part
                break

    def _extract_interfaces(self, contract_model: ContractModel) -> None:
        """
        提取接口信息

        Args:
            contract_model: 合约模型
        """
        interfaces = []

        # 从AST中提取接口和继承信息
        if contract_model.ast and "nodes" in contract_model.ast:
            for node in contract_model.ast["nodes"]:
                if node.get("nodeType") == "ContractDefinition":
                    kind = node.get("contractKind")
                    name = node.get("name")

                    # 添加接口
                    if kind == "interface" and name:
                        interfaces.append(name)

                    # 添加继承
                    base_contracts = node.get("baseContracts", [])
                    for base in base_contracts:
                        base_name = base.get("baseName", {}).get("name")
                        if base_name and base_name not in interfaces:
                            interfaces.append(base_name)

        contract_model.interfaces = interfaces

    def _infer_contract_type(self, contract_model: ContractModel) -> None:
        """
        推断合约类型

        Args:
            contract_model: 合约模型
        """
        # 通过接口和继承信息推断合约类型
        interfaces = set(contract_model.interfaces)
        known_types = {
            "ERC20": {"IERC20", "ERC20", "IERC20Metadata", "ERC20Detailed", "ERC20Burnable"},
            "ERC721": {"IERC721", "ERC721", "IERC721Metadata", "IERC721Enumerable"},
            "ERC1155": {"IERC1155", "ERC1155", "IERC1155MetadataURI"},
            "Ownable": {"Ownable"},
            "Pausable": {"Pausable"},
        }

        # 检查源代码是否包含明显的特征
        source_combined = ""
        for source in contract_model.source_code.values():
            source_combined += source

        features = {
            "DEX": ["swap", "liquidity", "pool", "pair", "amm", "reserv"],
            "Lending": ["borrow", "lend", "collateral", "repay", "interest", "apy"],
            "Staking": ["stake", "reward", "yield", "validator", "delegate"],
            "DAO": ["govern", "proposal", "vote", "quorum", "dao"],
        }

        # 确定合约类型
        contract_type = None

        # 先通过接口判断
        for type_name, type_interfaces in known_types.items():
            if interfaces.intersection(type_interfaces):
                contract_type = type_name
                break

        # 如果没有通过接口判断出类型，尝试通过特征判断
        if not contract_type:
            for type_name, keywords in features.items():
                if any(keyword in source_combined.lower() for keyword in keywords):
                    contract_type = type_name
                    break

        contract_model.contract_type = contract_type


class VyperParser(ContractParser):
    """Vyper智能合约解析器"""

    def __init__(self, vyper_version: Optional[str] = None) -> None:
        """
        初始化解析器

        Args:
            vyper_version: Vyper编译器版本，如果为None则使用默认版本
        """
        self.vyper_version = vyper_version
        self.vyper_path = self._find_vyper()

    def _find_vyper(self) -> str:
        """
        寻找Vyper编译器路径

        Returns:
            编译器路径

        Raises:
            ParserError: 找不到编译器
        """
        # 先检查环境变量
        vyper_path = os.environ.get("VYPER_PATH")
        if vyper_path and os.path.exists(vyper_path):
            return vyper_path

        # 然后检查常见路径
        common_paths = [
            "vyper",  # 在PATH中
            "/usr/bin/vyper",
            "/usr/local/bin/vyper",
        ]

        for path in common_paths:
            if self._check_vyper(path):
                return path

        raise ParserError("找不到Vyper编译器，请安装或指定路径")

    def _check_vyper(self, path: str) -> bool:
        """
        检查Vyper编译器是否可用

        Args:
            path: 编译器路径

        Returns:
            是否可用
        """
        try:
            result = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5)
            return result.returncode == 0
        except Exception:
            return False

    def parse(
        self, contract_path: str, language: Optional[ContractLanguage] = None
    ) -> ContractModel:
        """
        解析Vyper合约

        Args:
            contract_path: 合约文件路径
            language: 合约语言类型，如果为None则自动检测

        Returns:
            解析后的合约模型

        Raises:
            ParserError: 解析过程中出错
        """
        if language is not None and language != ContractLanguage.VYPER:
            raise ParserError(f"不支持的语言类型: {language}")

        # 检查文件是否存在
        if not os.path.exists(contract_path):
            raise ParserError(f"合约文件不存在: {contract_path}")

        # 读取合约源代码
        try:
            with open(contract_path, encoding="utf-8") as f:
                source_code = f.read()
        except Exception as e:
            raise ParserError(f"读取合约文件失败: {e}")

        # 确定合约名称
        contract_name = os.path.basename(contract_path)
        if contract_name.endswith(".vy"):
            contract_name = contract_name[:-3]

        # 提取AST
        ast = self.extract_ast(source_code, ContractLanguage.VYPER)

        # 创建合约模型
        contract_model = ContractModel(
            id=str(uuid.uuid4()),
            name=contract_name,
            language=ContractLanguage.VYPER,
            source_code={contract_path: source_code},
            ast=ast,
        )

        # 提取依赖
        dependencies = self.extract_dependencies(contract_model)
        contract_model.dependencies = {dep: "" for dep in dependencies}

        # 提取接口
        self._extract_interfaces(contract_model)

        # 尝试推断合约类型
        self._infer_contract_type(contract_model)

        return contract_model

    def extract_ast(self, contract_content: str, language: ContractLanguage) -> Dict[str, Any]:
        """
        提取Vyper抽象语法树

        Args:
            contract_content: 合约源代码
            language: 合约语言类型

        Returns:
            AST字典

        Raises:
            ParserError: 提取AST过程中出错
        """
        # 创建临时文件
        with tempfile.NamedTemporaryFile(
            suffix=".vy", mode="w+", encoding="utf-8", delete=False
        ) as temp_file:
            temp_file.write(contract_content)
            temp_file_path = temp_file.name

        try:
            # 使用vyper获取AST
            cmd = [self.vyper_path, "-f", "ast", temp_file_path]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if result.returncode != 0:
                raise ParserError(f"生成AST失败: {result.stderr}")

            # 解析AST输出
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError as e:
                raise ParserError(f"解析AST JSON失败: {e}")
        finally:
            # 删除临时文件
            try:
                os.unlink(temp_file_path)
            except Exception:
                pass

    def extract_cfg(self, ast: Dict[str, Any]) -> Dict[str, Any]:
        """
        从AST构建控制流图

        Args:
            ast: 抽象语法树

        Returns:
            CFG字典

        Raises:
            ParserError: 构建CFG过程中出错
        """
        # Vyper的CFG构建比较复杂，这里提供一个简化实现
        cfg = {"nodes": [], "edges": [], "functions": {}}

        # 提取函数定义
        functions = ast.get("contract_defs", {})
        for func_name, func_def in functions.items():
            if isinstance(func_def, dict) and func_def.get("type") == "FunctionDef":
                function_id = func_name

                # 创建函数节点
                function_node = {"id": function_id, "type": "function", "name": func_name}
                cfg["nodes"].append(function_node)

                # 处理函数体
                body = func_def.get("body", {})
                if body:
                    cfg["functions"][func_name] = self._process_function_body(body, function_id)

        return cfg

    def _process_function_body(self, body: Dict[str, Any], parent_id: str) -> Dict[str, Any]:
        """
        处理函数体，构建函数内的CFG

        Args:
            body: 函数体AST节点
            parent_id: 父节点ID

        Returns:
            函数CFG
        """
        # 简化实现
        function_cfg = {"nodes": [], "edges": []}

        return function_cfg

    def extract_dependencies(self, contract_model: ContractModel) -> List[str]:
        """
        提取合约依赖关系

        Args:
            contract_model: 合约模型

        Returns:
            依赖列表

        Raises:
            ParserError: 提取依赖过程中出错
        """
        dependencies = []

        # 遍历源代码提取import语句
        for file_path, source_code in contract_model.source_code.items():
            lines = source_code.split("\n")
            for line in lines:
                line = line.strip()
                if line.startswith("import "):
                    # 解析import语句
                    import_path = ""
                    import_part = line[7:].strip()
                    if "as" in import_part:
                        import_path = import_part.split("as")[0].strip()
                    else:
                        import_path = import_part

                    import_path = import_path.strip('"').strip("'")
                    if import_path and import_path not in dependencies:
                        dependencies.append(import_path)

        return dependencies

    def _extract_interfaces(self, contract_model: ContractModel) -> None:
        """
        提取接口信息

        Args:
            contract_model: 合约模型
        """
        # Vyper没有明确的接口概念，这里简化实现
        contract_model.interfaces = []

    def _infer_contract_type(self, contract_model: ContractModel) -> None:
        """
        推断合约类型

        Args:
            contract_model: 合约模型
        """
        # 通过源代码特征推断合约类型
        source_combined = ""
        for source in contract_model.source_code.values():
            source_combined += source

        features = {
            "ERC20": ["@external\n@view\ndef balanceOf", "def transfer", "totalSupply", "ERC20"],
            "ERC721": ["@external\n@view\ndef ownerOf", "def tokenURI", "ERC721"],
            "DEX": ["swap", "liquidity", "pool", "pair", "amm", "reserv"],
            "Lending": ["borrow", "lend", "collateral", "repay", "interest", "apy"],
            "Staking": ["stake", "reward", "yield", "validator", "delegate"],
            "DAO": ["govern", "proposal", "vote", "quorum", "dao"],
        }

        # 确定合约类型
        contract_type = None

        for type_name, keywords in features.items():
            if any(keyword in source_combined for keyword in keywords):
                contract_type = type_name
                break

        contract_model.contract_type = contract_type


class UnifiedContractParser:
    """统一合约解析器"""

    def __init__(self) -> None:
        """初始化统一解析器"""
        self.parsers = {
            ContractLanguage.SOLIDITY: SolidityParser(),
            ContractLanguage.VYPER: VyperParser(),
            # 其他语言解析器可以在这里添加
        }

    def parse(
        self, contract_path: str, language: Optional[ContractLanguage] = None
    ) -> ContractModel:
        """
        解析合约

        Args:
            contract_path: 合约文件路径
            language: 合约语言类型，如果为None则自动检测

        Returns:
            解析后的合约模型

        Raises:
            ParserError: 解析过程中出错
        """
        # 如果未指定语言，尝试自动检测
        if language is None:
            language = self._detect_language(contract_path)

        # 获取对应的解析器
        if language not in self.parsers:
            raise ParserError(f"不支持的语言类型: {language}")

        parser = self.parsers[language]
        return parser.parse(contract_path, language)

    def _detect_language(self, contract_path: str) -> ContractLanguage:
        """
        检测合约语言类型

        Args:
            contract_path: 合约文件路径

        Returns:
            合约语言类型

        Raises:
            ParserError: 检测语言类型过程中出错
        """
        # 通过文件扩展名检测
        if contract_path.endswith(".sol"):
            return ContractLanguage.SOLIDITY
        if contract_path.endswith(".vy"):
            return ContractLanguage.VYPER

        # 如果无法通过扩展名确定，尝试读取文件内容
        try:
            with open(contract_path, encoding="utf-8") as f:
                content = f.read(1024)  # 只读取前1KB

                # 检查Solidity特征
                if "pragma solidity" in content or "contract " in content:
                    return ContractLanguage.SOLIDITY

                # 检查Vyper特征
                if "@public" in content or "@external" in content:
                    return ContractLanguage.VYPER
        except Exception as e:
            raise ParserError(f"检测语言类型时读取文件失败: {e}")

        # 默认返回未知类型
        return ContractLanguage.UNKNOWN
