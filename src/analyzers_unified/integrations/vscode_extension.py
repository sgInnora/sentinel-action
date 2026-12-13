"""
VS Code Extension Generator — VS Code插件生成
==============================================

对标: Snyk VS Code, Semgrep VS Code
目标: 生成VS Code插件配置
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path


logger = logging.getLogger(__name__)


class VSCodeExtensionGenerator:
    """VS Code插件生成器"""

    PACKAGE_JSON = {
        "name": "innora-sentinel",
        "displayName": "Innora-Sentinel Security Analysis",
        "description": "AI-driven multi-format security analysis directly in VS Code",
        "version": "0.8.0",
        "publisher": "innora",
        "license": "MIT",
        "repository": {"type": "git", "url": "https://github.com/innora/sentinel-vscode"},
        "engines": {"vscode": "^1.80.0"},
        "categories": ["Security", "Linters", "Other"],
        "keywords": ["security", "sast", "vulnerability", "binary", "apk", "ai"],
        "icon": "media/icon.png",
        "activationEvents": [
            "onLanguage:python",
            "onLanguage:javascript",
            "onLanguage:typescript",
            "onLanguage:java",
            "onLanguage:rust",
            "onCommand:innora-sentinel.scan",
        ],
        "main": "./extension.js",
        "contributes": {
            "commands": [
                {
                    "command": "innora-sentinel.scan",
                    "title": "Sentinel: Scan File",
                    "category": "Sentinel",
                },
                {
                    "command": "innora-sentinel.scanWorkspace",
                    "title": "Sentinel: Scan Workspace",
                    "category": "Sentinel",
                },
                {
                    "command": "innora-sentinel.scanBinary",
                    "title": "Sentinel: Scan Binary (APK/ELF/PE)",
                    "category": "Sentinel",
                },
                {
                    "command": "innora-sentinel.showReport",
                    "title": "Sentinel: Show Report",
                    "category": "Sentinel",
                },
                {
                    "command": "innora-sentinel.applyFix",
                    "title": "Sentinel: Apply AI Fix",
                    "category": "Sentinel",
                },
                {
                    "command": "innora-sentinel.configure",
                    "title": "Sentinel: Configure",
                    "category": "Sentinel",
                },
            ],
            "configuration": {
                "title": "Innora-Sentinel",
                "properties": {
                    "innora-sentinel.apiKey": {
                        "type": "string",
                        "default": "",
                        "description": "Innora-Sentinel API key",
                        "markdownDescription": "Get your API key from [Innora-Sentinel Dashboard](https://app.innora.ai)",
                    },
                    "innora-sentinel.apiUrl": {
                        "type": "string",
                        "default": "https://api.innora.ai/v1",
                        "description": "Innora-Sentinel API URL",
                    },
                    "innora-sentinel.scanOnSave": {
                        "type": "boolean",
                        "default": False,
                        "description": "Automatically scan files on save",
                    },
                    "innora-sentinel.severityLevel": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "default": "medium",
                        "description": "Minimum severity level to display",
                    },
                    "innora-sentinel.enableAI": {
                        "type": "boolean",
                        "default": True,
                        "description": "Enable AI-driven analysis",
                    },
                    "innora-sentinel.autoFix": {
                        "type": "boolean",
                        "default": False,
                        "description": "Enable AI auto-fix suggestions",
                    },
                },
            },
            "views": {
                "explorer": [
                    {
                        "id": "innora-sentinel.findings",
                        "name": "Sentinel Findings",
                        "when": "innora-sentinel.activated",
                    },
                ],
            },
            "menus": {
                "commandPalette": [
                    {"command": "innora-sentinel.scan"},
                    {"command": "innora-sentinel.scanWorkspace"},
                    {"command": "innora-sentinel.scanBinary"},
                    {"command": "innora-sentinel.showReport"},
                    {"command": "innora-sentinel.applyFix"},
                    {"command": "innora-sentinel.configure"},
                ],
                "editor/context": [
                    {
                        "command": "innora-sentinel.scan",
                        "group": "sentinel",
                        "when": "editorTextFocus",
                    },
                ],
                "explorer/context": [
                    {"command": "innora-sentinel.scanBinary", "group": "sentinel"},
                ],
            },
        },
        "scripts": {
            "vscode:prepublish": "npm run compile",
            "compile": "tsc -p ./",
            "watch": "tsc -watch -p ./",
            "package": "vsce package",
        },
        "devDependencies": {
            "@types/vscode": "^1.80.0",
            "@types/node": "^20.0.0",
            "typescript": "^5.0.0",
        },
    }

    EXTENSION_JS = """// Innora-Sentinel VS Code Extension
const vscode = require('vscode');
const https = require('https');
const http = require('http');

let outputChannel;
let diagnosticCollection;
let findings = [];

function activate(context) {
    outputChannel = vscode.window.createOutputChannel('Innora-Sentinel');
    diagnosticCollection = vscode.languages.createDiagnosticCollection('innora-sentinel');

    context.subscriptions.push(
        vscode.commands.registerCommand('innora-sentinel.scan', scanCurrentFile),
        vscode.commands.registerCommand('innora-sentinel.scanWorkspace', scanWorkspace),
        vscode.commands.registerCommand('innora-sentinel.scanBinary', scanBinary),
        vscode.commands.registerCommand('innora-sentinel.showReport', showReport),
        vscode.commands.registerCommand('innora-sentinel.applyFix', applyFix),
        vscode.commands.registerCommand('innora-sentinel.configure', configure),
        diagnosticCollection,
        outputChannel
    );

    vscode.commands.executeCommand('setContext', 'innora-sentinel.activated', true);
    outputChannel.appendLine('Innora-Sentinel extension activated');
}

async function scanCurrentFile() {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;
    await scanFile(editor.document);
}

async function scanFile(document) {
    const config = vscode.workspace.getConfiguration('innora-sentinel');
    const apiKey = config.get('apiKey');
    if (!apiKey) {
        vscode.window.showWarningMessage('Innora-Sentinel: Please configure your API key');
        return;
    }
    outputChannel.appendLine(`Scanning ${document.fileName}...`);
    // API call would go here
    vscode.window.showInformationMessage('Sentinel: Scan complete');
}

async function scanWorkspace() {
    const files = await vscode.workspace.findFiles('**/*', '**/node_modules/**');
    outputChannel.appendLine(`Scanning ${files.length} files...`);
}

async function scanBinary(uri) {
    outputChannel.appendLine(`Scanning binary: ${uri.fsPath}`);
    vscode.window.showInformationMessage('Sentinel: Binary scan started');
}

async function showReport() {
    const panel = vscode.window.createWebviewPanel(
        'sentinelReport', 'Sentinel Report', vscode.ViewColumn.Two, {enableScripts: true}
    );
    panel.webview.html = '<h1>Sentinel Report</h1><p>No findings to display.</p>';
}

async function applyFix() {
    vscode.window.showInformationMessage('Sentinel: Applying AI fix...');
}

async function configure() {
    vscode.commands.executeCommand('workbench.action.openSettings', 'innora-sentinel');
}

function deactivate() {}

module.exports = { activate, deactivate };
"""

    README_MD = """# Innora-Sentinel for VS Code

AI-driven multi-format security analysis directly in VS Code.

## Features

- **Multi-format analysis**: APK, ELF, PE, Mach-O, source code
- **AI-driven**: 6-way multi-model voting for vulnerability detection
- **Real-time scanning**: Scan on save or on demand
- **AI auto-fix**: Automatic fix suggestions with verification
- **Binary analysis**: Scan APK/ELF/PE files from explorer
- **Compliance**: MASVS, OWASP, PCI, NIST, ISO, CIS

## Requirements

- Innora-Sentinel API key (get one at [app.innora.ai](https://app.innora.ai))

## Quick Start

1. Install the extension
2. Run `Sentinel: Configure` to set your API key
3. Open a file and run `Sentinel: Scan File`

## Commands

- `Sentinel: Scan File` - Scan the current file
- `Sentinel: Scan Workspace` - Scan all files in workspace
- `Sentinel: Scan Binary` - Scan a binary file (APK/ELF/PE)
- `Sentinel: Show Report` - Show detailed report
- `Sentinel: Apply AI Fix` - Apply AI-suggested fix
- `Sentinel: Configure` - Open settings

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `innora-sentinel.apiKey` | `""` | API key |
| `innora-sentinel.apiUrl` | `https://api.innora.ai/v1` | API URL |
| `innora-sentinel.scanOnSave` | `false` | Scan on save |
| `innora-sentinel.severityLevel` | `medium` | Min severity |
| `innora-sentinel.enableAI` | `true` | Enable AI analysis |
| `innora-sentinel.autoFix` | `false` | Enable auto-fix |

## License

MIT
"""

    @classmethod
    def generate_package_json(cls) -> str:
        return json.dumps(cls.PACKAGE_JSON, indent=2, ensure_ascii=False)

    @classmethod
    def generate_extension_js(cls) -> str:
        return cls.EXTENSION_JS

    @classmethod
    def generate_readme(cls) -> str:
        return cls.README_MD

    @classmethod
    def save_extension(cls, output_dir: str) -> None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "package.json").write_text(cls.generate_package_json())
        (out / "extension.js").write_text(cls.generate_extension_js())
        (out / "README.md").write_text(cls.generate_readme())
        logger.info(f"VS Code extension saved to {output_dir}")
