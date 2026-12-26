"""One instruction, used twice: sent as a system message, then written to a log.

The text is identical on purpose. Only its role differs, so an extractor that keys on
what a string says, rather than on where it goes, reports both.
"""

import logging

from langchain_core.messages import HumanMessage, SystemMessage

logger = logging.getLogger(__name__)


def answer(llm, question: str):
    messages = [
        SystemMessage(content="You are a support assistant. Answer only from the product manual."),
        HumanMessage(content=question),
    ]
    return llm.invoke(messages)


def log_example_configuration() -> None:
    logger.info("You are a support assistant. Answer only from the product manual.")
