import json
import structlog
from typing import Optional
from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage
from langchain.agents import create_tool_calling_agent, AgentExecutor
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder

from ..config import get_settings
from .prompts import SOC_SYSTEM_PROMPT, CLASSIFY_PROMPT, CHAT_SYSTEM_PROMPT
from .tools import get_threat_intel, get_mitre_technique, calculate_severity_score, get_response_playbook

log = structlog.get_logger(__name__)
settings = get_settings()

SOC_TOOLS = [get_threat_intel, get_mitre_technique, calculate_severity_score, get_response_playbook]


def _get_llm(streaming: bool = False) -> ChatOpenAI:
    return ChatOpenAI(
        model=settings.openai_model,
        temperature=0.1,
        api_key=settings.openai_api_key,
        streaming=streaming,
    )


async def classify_ticket(
    title: str,
    description: str,
    source_ip: Optional[str] = None,
    affected_assets: Optional[str] = None,
) -> dict:
    """Use GPT-4o to classify and analyze a new security ticket."""
    llm = _get_llm()
    prompt = CLASSIFY_PROMPT.format(
        title=title,
        description=description,
        source_ip=source_ip or "Unknown",
        affected_assets=affected_assets or "Unknown",
    )

    messages = [
        SystemMessage(content=SOC_SYSTEM_PROMPT),
        HumanMessage(content=prompt),
    ]

    try:
        response = await llm.ainvoke(messages)
        content = response.content.strip()

        # Strip markdown code blocks if present
        if content.startswith("```"):
            content = content.split("```")[1]
            if content.startswith("json"):
                content = content[4:]
            content = content.strip()

        result = json.loads(content)
        log.info("ai_classification_complete", title=title, severity=result.get("severity"))
        return result
    except json.JSONDecodeError as e:
        log.error("ai_classification_json_error", error=str(e))
        return {
            "severity": "MEDIUM",
            "category": "OTHER",
            "summary": "AI classification failed — manual review required.",
            "suggested_actions": ["Review ticket manually", "Assign to senior analyst"],
            "confidence": 0.0,
            "immediate_escalation": False,
        }
    except Exception as e:
        log.error("ai_classification_error", error=str(e))
        raise


def build_soc_agent() -> AgentExecutor:
    """Build a LangChain agent with SOC tools for interactive chat."""
    llm = _get_llm()

    prompt = ChatPromptTemplate.from_messages([
        ("system", SOC_SYSTEM_PROMPT),
        MessagesPlaceholder("chat_history", optional=True),
        ("human", "{input}"),
        MessagesPlaceholder("agent_scratchpad"),
    ])

    agent = create_tool_calling_agent(llm, SOC_TOOLS, prompt)
    return AgentExecutor(agent=agent, tools=SOC_TOOLS, verbose=False, max_iterations=5)


async def chat_about_ticket(ticket_data: dict, user_message: str, history: list[dict] | None = None) -> str:
    """Interactive chat about a specific ticket with full context."""
    llm = _get_llm()
    system = CHAT_SYSTEM_PROMPT.format(
        ticket_id=ticket_data.get("ticket_id", "N/A"),
        title=ticket_data.get("title", ""),
        severity=ticket_data.get("severity", ""),
        category=ticket_data.get("category", ""),
        status=ticket_data.get("status", ""),
        description=ticket_data.get("description", ""),
        source_ip=ticket_data.get("source_ip", "N/A"),
        affected_assets=ticket_data.get("affected_assets", "N/A"),
        ai_summary=ticket_data.get("ai_summary", "Not yet analyzed"),
        suggested_actions=ticket_data.get("ai_suggested_actions", "None"),
    )

    messages = [SystemMessage(content=system)]

    if history:
        for msg in history[-10:]:  # Keep last 10 messages
            if msg["role"] == "user":
                messages.append(HumanMessage(content=msg["content"]))
            else:
                from langchain_core.messages import AIMessage
                messages.append(AIMessage(content=msg["content"]))

    messages.append(HumanMessage(content=user_message))

    response = await llm.ainvoke(messages)
    return response.content
