import os
import requests
from dotenv import load_dotenv

load_dotenv()

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
OPENROUTER_MODEL = os.getenv(
    "OPENROUTER_MODEL",
    "deepseek/deepseek-chat-v3-0324:free"
)

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"


def generate_security_recommendation(threat_data):
    """
    Sends vulnerability/open port/software data to DeepSeek AI
    and returns remediation recommendations.
    """

    if not OPENROUTER_API_KEY:
        return {
            "success": False,
            "response": "Missing OpenRouter API key."
        }

    prompt = f"""
You are a cybersecurity SOC analyst.

Analyze the following security issue detected by the SecOps monitoring system.

Return:
1. Threat summary
2. Risk explanation
3. Why it is dangerous
4. Step-by-step remediation
5. Commands if applicable
6. Best practices
7. Priority level (Critical/High/Medium/Low)

Security Issue:
{threat_data}

Keep the response practical and beginner-friendly.
"""

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost:5173",
        "X-Title": "SecOps AI Assistant"
    }

    payload = {
        "model": OPENROUTER_MODEL,
        "messages": [
            {
                "role": "user",
                "content": prompt
            }
        ],
        "temperature": 0.3,
        "max_tokens": 800
    }

    try:
        response = requests.post(
            OPENROUTER_URL,
            headers=headers,
            json=payload,
            timeout=60
        )

        data = response.json()

        if "choices" not in data:
            return {
                "success": False,
                "response": data
            }

        ai_response = data["choices"][0]["message"]["content"]

        return {
            "success": True,
            "response": ai_response
        }

    except Exception as e:
        return {
            "success": False,
            "response": str(e)
        }