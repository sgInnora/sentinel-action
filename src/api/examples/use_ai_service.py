#!/usr/bin/env python3
"""
Example script demonstrating how to use the AI service
"""

import logging
import os
import sys

from dotenv import load_dotenv


# Add parent directory to path so we can import the service
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Load environment variables from .env file
load_dotenv(os.path.join(os.path.dirname(__file__), "../.env"))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Import the AI service
from services.ai_service import AIService


def test_ai_providers() -> None:
    """Test all AI providers"""
    # List of providers to test
    providers = ["ollama", "openai", "claude"]

    for provider_name in providers:
        logger.info(f"Testing {provider_name} provider...")
        try:
            # Initialize provider
            ai_service = AIService(provider_name=provider_name)
            provider = ai_service.provider

            # Check if provider is available
            available = (
                provider.check_availability() if hasattr(provider, "check_availability") else False
            )

            if available:
                logger.info(f"✅ {provider_name} is available")

                # Try a simple prompt
                prompt = "What is the capital of France? Answer in one word."
                try:
                    response = ai_service.generate_response(prompt)
                    logger.info(f"Response: {response}")
                except Exception as e:
                    logger.error(f"Failed to generate response: {e!s}")
            else:
                logger.warning(f"❌ {provider_name} is not available")
        except Exception as e:
            logger.error(f"Error testing {provider_name}: {e!s}")

        print("-" * 50)


def analyze_code_sample() -> None:
    """Test code analysis with the default provider"""
    # Initialize AI service with default provider
    ai_service = AIService()
    logger.info(f"Using {ai_service.provider_name} provider for code analysis")

    # Simple code sample with a potential security issue
    code = """
    def process_login(username, password):
        if username == "admin" and password == "admin123":
            return {"status": "success", "token": "secret_token"}
        else:
            return {"status": "error"}
    """

    try:
        # Analyze the code
        result = ai_service.analyze_code(code)

        # Display result
        logger.info(f"Analysis result (using {ai_service.provider_name}):")
        logger.info(f"Issues found: {len(result.get('issues', []))}")

        for i, issue in enumerate(result.get("issues", [])):
            logger.info(f"Issue {i + 1}: {issue}")

        logger.info("\nFull analysis:")
        logger.info(result.get("result", "No analysis result"))
    except Exception as e:
        logger.error(f"Code analysis failed: {e!s}")


def main() -> None:
    """Main function"""
    print("==== Testing AI Providers ====")
    test_ai_providers()

    print("\n==== Testing Code Analysis ====")
    analyze_code_sample()


if __name__ == "__main__":
    main()
