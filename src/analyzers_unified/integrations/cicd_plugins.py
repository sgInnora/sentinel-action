"""
CI/CD Plugin Generator — GitLab CI/Jenkins插件生成
====================================================

对标: Snyk CI/CD, Semgrep CI/CD
目标: 生成GitLab CI和Jenkins配置
"""

from __future__ import annotations

import logging
from pathlib import Path


logger = logging.getLogger(__name__)


class GitLabCIPlugin:
    """GitLab CI插件"""

    GITLAB_CI_YML = """# Innora-Sentinel GitLab CI Integration
# Add this to your .gitlab-ci.yml

stages:
  - security

variables:
  SENTINEL_API_URL: "https://api.innora.ai/v1"
  # SENTINEL_API_KEY: Set as CI/CD variable in GitLab settings

sentinel:scan:
  stage: security
  image: innora/sentinel-cli:latest
  script:
    - sentinel scan --file $CI_PROJECT_DIR --format sarif -o sentinel-report.sarif
    - sentinel scan --file $CI_PROJECT_DIR --format json -o sentinel-report.json
  artifacts:
    reports:
      sast: sentinel-report.sarif
    paths:
      - sentinel-report.json
    expire_in: 30 days
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == "main"
    - if: $CI_COMMIT_BRANCH == "master"

sentinel:gate:
  stage: security
  needs: ["sentinel:scan"]
  script:
    - sentinel gate --report sentinel-report.sarif --max-critical 0 --max-high 5
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  allow_failure: false

sentinel:auto-fix:
  stage: security
  needs: ["sentinel:scan"]
  script:
    - sentinel auto-fix --repo $CI_PROJECT_DIR --platform gitlab --dry-run
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  allow_failure: true
"""

    GITLAB_MR_TEMPLATE = """## Sentinel Security Scan Results

This MR has been automatically scanned by Innora-Sentinel.

### Summary

- **Critical**: $CRITICAL_COUNT
- **High**: $HIGH_COUNT
- **Medium**: $MEDIUM_COUNT
- **Low**: $LOW_COUNT

### Report

Full report available in the [Sentinel Report artifact](/-/jobs/$CI_JOB_ID/artifacts/file/sentinel-report.json)

### Auto-Fix

Sentinel can automatically create fix commits. Run the `sentinel:auto-fix` job to generate fixes.
"""

    @classmethod
    def generate_gitlab_ci(cls) -> str:
        return cls.GITLAB_CI_YML

    @classmethod
    def generate_mr_template(cls) -> str:
        return cls.GITLAB_MR_TEMPLATE

    @classmethod
    def save(cls, output_dir: str) -> None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "gitlab-ci.yml").write_text(cls.generate_gitlab_ci())
        (out / "merge_request_template.md").write_text(cls.generate_mr_template())


class JenkinsPlugin:
    """Jenkins插件"""

    JENKINSFILE = """// Innora-Sentinel Jenkins Integration
// Add this to your Jenkinsfile

pipeline {
    agent any

    environment {
        SENTINEL_API_URL = 'https://api.innora.ai/v1'
        SENTINEL_API_KEY = credentials('sentinel-api-key')
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Sentinel Security Scan') {
            steps {
                sh '''
                    docker run --rm \\
                        -v "$WORKSPACE:/workspace" \\
                        -e SENTINEL_API_KEY \\
                        -e SENTINEL_API_URL \\
                        innora/sentinel-cli:latest \\
                        scan --file /workspace --format sarif -o /workspace/sentinel-report.sarif
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'sentinel-report.sarif', allowEmptyArchive: true
                    publishSARIF sarifFilePath: 'sentinel-report.sarif'
                }
            }
        }

        stage('Security Gate') {
            steps {
                sh '''
                    docker run --rm \\
                        -v "$WORKSPACE:/workspace" \\
                        -e SENTINEL_API_KEY \\
                        -e SENTINEL_API_URL \\
                        innora/sentinel-cli:latest \\
                        gate --report /workspace/sentinel-report.sarif --max-critical 0 --max-high 5
                '''
            }
        }

        stage('Auto-Fix (Optional)') {
            when {
                anyOf {
                    branch 'main'
                    branch 'master'
                }
            }
            steps {
                sh '''
                    docker run --rm \\
                        -v "$WORKSPACE:/workspace" \\
                        -e SENTINEL_API_KEY \\
                        -e SENTINEL_API_URL \\
                        innora/sentinel-cli:latest \\
                        auto-fix --repo /workspace --platform github --dry-run
                '''
            }
        }
    }

    post {
        failure {
            emailext (
                subject: 'Sentinel Security Gate Failed: $PROJECT_NAME - Build #$BUILD_NUMBER',
                body: 'The Sentinel security gate has failed. Check the build for details.',
                to: '$DEFAULT_RECIPIENTS'
            )
        }
    }
}
"""

    JENKINS_PLUGIN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<plugin>
  <name>innora-sentinel</name>
  <displayName>Innora-Sentinel Security</displayName>
  <description>AI-driven multi-format security analysis for Jenkins</description>
  <version>0.8.0</version>
  <vendor>Innora</vendor>
</plugin>
"""

    @classmethod
    def generate_jenkinsfile(cls) -> str:
        return cls.JENKINSFILE

    @classmethod
    def generate_plugin_xml(cls) -> str:
        return cls.JENKINS_PLUGIN_XML

    @classmethod
    def save(cls, output_dir: str) -> None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "Jenkinsfile").write_text(cls.generate_jenkinsfile())
        (out / "plugin.xml").write_text(cls.generate_plugin_xml())


class GitHubActionsPlugin:
    """GitHub Actions插件 (增强版)"""

    GITHUB_ACTION_YML = """# Innora-Sentinel GitHub Action
# .github/workflows/sentinel.yml
name: Sentinel Security Scan

on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]

jobs:
  sentinel-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Sentinel Scan
        uses: innora/sentinel-action@v1
        with:
          api-key: ${{ secrets.SENTINEL_API_KEY }}
          file: .
          format: sarif
          output: sentinel-report.sarif

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sentinel-report.sarif

      - name: Security Gate
        uses: innora/sentinel-action@v1
        with:
          command: gate
          report: sentinel-report.sarif
          max-critical: 0
          max-high: 5

      - name: Auto-Fix (Optional)
        if: github.event_name == 'pull_request'
        uses: innora/sentinel-action@v1
        with:
          command: auto-fix
          platform: github
          dry-run: true
"""

    @classmethod
    def generate_action_yml(cls) -> str:
        return cls.GITHUB_ACTION_YML

    @classmethod
    def save(cls, output_dir: str) -> None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "sentinel.yml").write_text(cls.generate_action_yml())
