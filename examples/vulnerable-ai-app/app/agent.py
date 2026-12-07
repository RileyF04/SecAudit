# INTENTIONALLY VULNERABLE DEMO
from langchain.agents import AgentType, initialize_agent
from langchain_experimental.tools import PythonREPLTool
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o")
# BUG: the model gets a general-purpose Python interpreter (LLM06 / ASI05)
agent = initialize_agent([PythonREPLTool()], llm, agent=AgentType.ZERO_SHOT_REACT_DESCRIPTION)


def run(task: str) -> str:
    return agent.invoke({"input": task})["output"]
