import asyncio
import os

from innora_ai_sdk import EnhancedLLMClient, LLMConfig, ProviderConfig, ProviderType


async def main() -> None:
    # 1. Setup Config (Using Env Vars)
    config = LLMConfig(
        providers=[
            ProviderConfig(
                provider_type=ProviderType.OPENAI,
                api_key=os.getenv("OPENAI_API_KEY", "sk-placeholder"),
                default_model="gpt-4-turbo",
            )
        ]
    )

    # 2. Initialize Client from SDK
    client = EnhancedLLMClient(config)

    # 3. Test Chat
    try:
        print(f"🤖 Initializing innora-ai-sdk Client with {config.providers[0].provider_type}...")
        response = await client.generate("Hello, are you working from the shared library?")
        print(f"✅ Response received: {response.content}")

    except Exception as e:
        print(f"❌ Error: {e}")


if __name__ == "__main__":
    asyncio.run(main())
