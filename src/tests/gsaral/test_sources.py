"""Client documents must never be shown as (non-existent) arXiv links."""

from langchain_core.messages import ToolMessage
from src.services.agents.nodes.utils import extract_sources_from_tool_messages
from src.services.sources import is_arxiv_id, source_link


def test_source_link_rules():
    assert source_link("1706.03762v5") == "https://arxiv.org/pdf/1706.03762.pdf"
    assert source_link("1706.03762", kind="abs") == "https://arxiv.org/abs/1706.03762"
    assert source_link("gold-dfa4ea0e0545a7b7") == "doc://GOLD/gold-dfa4ea0e0545a7b7"
    assert source_link("gold-dfa4ea0e0545a7b7", tier="GOLD", file_name="w.md") == "doc://GOLD/w.md"
    assert not is_arxiv_id("silver-0123456789abcdef") and is_arxiv_id("2401.12345")


def test_agent_sources_keep_doc_links():
    content = (
        "[Document(metadata={'arxiv_id': 'gold-dfa4ea0e0545a7b7', 'title': 'Golden Wealth', 'score': 0.9, "
        "'source': 'doc://GOLD/gold_wealth_products.md'}, page_content='8.10%'), "
        "Document(metadata={'arxiv_id': '1706.03762', 'title': 'Attention', 'score': 0.5, "
        "'source': 'https://arxiv.org/pdf/1706.03762.pdf'}, page_content='x')]"
    )
    srcs = extract_sources_from_tool_messages([ToolMessage(content=content, name="retrieve_papers", tool_call_id="1")])
    assert [s.url for s in srcs] == ["doc://GOLD/gold_wealth_products.md", "https://arxiv.org/pdf/1706.03762.pdf"]
