import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
# Import all service functions here
from .analysis import (
    process_analysis_task,
    save_functions,
    save_strings,
    save_vulnerabilities,
    update_analysis_status,
)
from .analysis_management import (
    build_analysis_result_response,
    cancel_analysis,
    get_analysis,
    get_analysis_history,
    get_analysis_result,
    get_analysis_statistics,
    get_analysis_status,
    get_single_analysis_statistics,
    retry_analysis,
    start_analysis_task,
)
from .config import analysis_config
from .dynamic_analysis import (
    fetch_and_save_dynamic_results,
    poll_dynamic_analysis_status,
    start_dynamic_analysis_task,
)
from .file_service import create_file, delete_file, get_file, get_files, update_file_owner
from .security_analyzer import (
    analyze_security,
    detect_anti_mechanisms_apk,
    generate_security_report,
)
from .websocket import manager


# Re-export for convenience
__all__ = [
    "analysis_config",
    "start_dynamic_analysis_task",
    "poll_dynamic_analysis_status",
    "fetch_and_save_dynamic_results",
    "process_analysis_task",
    "update_analysis_status",
    "save_functions",
    "save_strings",
    "save_vulnerabilities",
    "manager",
    "analyze_security",
    "detect_anti_mechanisms_apk",
    "generate_security_report",
    # File service functions
    "create_file",
    "get_file",
    "get_files",
    "delete_file",
    "update_file_owner",
    # Analysis management functions
    "start_analysis_task",
    "get_analysis",
    "get_analysis_status",
    "get_analysis_result",
    "build_analysis_result_response",
    "get_analysis_history",
    "get_analysis_statistics",
    "get_single_analysis_statistics",
    "cancel_analysis",
    "retry_analysis",
]
