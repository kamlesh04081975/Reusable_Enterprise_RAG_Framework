import logging
from contextlib import asynccontextmanager
from typing import Optional

from src.services.sources import source_link
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

logger = logging.getLogger(__name__)


class TelegramBot:
    """Telegram bot for Q&A via agentic RAG pipeline."""

    def __init__(
        self,
        bot_token: str,
        opensearch_client,
        embeddings_client,
        llm_client,
        cache_client=None,
        agentic_rag_service=None,
    ):
        self.bot_token = bot_token
        self.opensearch = opensearch_client
        self.embeddings = embeddings_client
        self.llm = llm_client
        self.cache = cache_client
        self.agentic_rag_service = agentic_rag_service
        self.application: Optional[Application] = None

    async def start(self) -> None:
        """Start bot with polling."""
        logger.info("Starting Telegram bot...")
        self.application = Application.builder().token(self.bot_token).build()

        self.application.add_handler(CommandHandler("start", self._start_command))
        self.application.add_handler(CommandHandler("help", self._help_command))
        self.application.add_handler(CommandHandler("search", self._search_command))
        self.application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, self._handle_question))

        await self.application.initialize()
        await self.application.start()
        await self.application.updater.start_polling()
        logger.info("Telegram bot started successfully")

    async def stop(self) -> None:
        """Stop bot."""
        if self.application:
            await self.application.updater.stop()
            await self.application.stop()
            await self.application.shutdown()
            logger.info("Telegram bot stopped")

    async def _start_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /start."""
        await update.message.reply_text(
            "Welcome to arXiv Paper Curator!\n\n"
            "Ask me questions about CS papers and I'll provide answers with sources.\n\n"
            "Commands:\n"
            "/help - Show this help\n"
            "/search <keywords> - Search papers"
        )

    async def _help_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /help."""
        await update.message.reply_text(
            "Send me any question about computer science research papers.\n\n"
            "Examples:\n"
            "- What are transformer architectures?\n"
            "- How does BERT work?\n"
            "- Explain attention mechanisms\n\n"
            "Use /search to find specific papers."
        )

    @asynccontextmanager
    async def _principal_scope(self, update: Update, query: str, endpoint: str):
        """Resolve the platform user for this chat and publish it for trimming + FinOps.

        Yields the Principal, or None when the chat is not mapped to a platform user.
        """
        import anyio
        from src.config import get_settings
        from src.finops.service import metered_request
        from src.iam.principal import reset_current_principal, set_current_principal
        from src.iam.service import build_principal, find_user_by_login
        from src.iam.store import get_store

        settings = get_settings()
        tg_id = str(update.effective_user.id) if update.effective_user else ""
        mapping = dict(
            pair.split(":", 1) for pair in settings.telegram.user_map.split(",") if ":" in pair
        )
        code = mapping.get(tg_id) or settings.telegram.service_user_code
        if not code:
            yield None
            return

        def _load():
            with get_store().session() as s:
                user = find_user_by_login(s, code)
                return build_principal(s, user, "service") if user else None

        principal = await anyio.to_thread.run_sync(_load)
        if principal is None:
            yield None
            return
        token = set_current_principal(principal)
        try:
            async with metered_request(principal, endpoint, settings, f"tg-{tg_id}", query):
                yield principal
        finally:
            reset_current_principal(token)

    async def _search_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /search."""
        query = " ".join(context.args or [])
        try:
            async with self._principal_scope(update, query, "telegram_search") as principal:
                if principal is None:
                    await update.message.reply_text("This chat is not linked to a platform user. Ask your admin.")
                    return
                await self._search_command_impl(update, context)
        except Exception as e:
            logger.error(f"Telegram search refused: {e}")
            await update.message.reply_text("Request refused (budget or policy).")

    async def _search_command_impl(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not context.args:
            await update.message.reply_text("Usage: /search <keywords>\nExample: /search neural networks")
            return

        query = " ".join(context.args)
        await update.message.chat.send_action("typing")

        try:
            query_embedding = await self.embeddings.embed_query(query)
            results = self.opensearch.search_unified(
                query=query,
                query_embedding=query_embedding,
                size=10,
                use_hybrid=True,
            )

            hits = results.get("hits", [])
            if not hits:
                await update.message.reply_text("No papers found. Try different keywords.")
                return

            seen_ids: set = set()
            unique_papers = []
            for hit in hits:
                arxiv_id = hit.get("arxiv_id", "")
                if arxiv_id and arxiv_id not in seen_ids:
                    seen_ids.add(arxiv_id)
                    unique_papers.append(hit)
                if len(unique_papers) >= 5:
                    break

            response = f"Found {len(unique_papers)} papers:\n\n"
            for idx, hit in enumerate(unique_papers, 1):
                title = hit.get("title", "Untitled")
                arxiv_id = hit.get("arxiv_id", "")
                url = source_link(arxiv_id, tier=hit.get("subscription_tier"), file_name=hit.get("file_name"), kind="abs")
                response += f"{idx}. {title}\n{url}\n\n"

            await update.message.reply_text(response, disable_web_page_preview=True)

        except Exception as e:
            logger.error(f"Search failed: {e}", exc_info=True)
            await update.message.reply_text("Search failed. Please try again later.")

    async def _handle_question(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle user questions via agentic RAG pipeline (as the mapped platform user)."""
        try:
            async with self._principal_scope(update, update.message.text or "", "telegram_ask") as principal:
                if principal is None:
                    await update.message.reply_text("This chat is not linked to a platform user. Ask your admin.")
                    return
                await self._handle_question_impl(update, context)
        except Exception as e:
            logger.error(f"Telegram question refused: {e}")
            await update.message.reply_text("Request refused (budget or policy).")

    async def _handle_question_impl(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.message.text
        user_id = str(update.effective_user.id) if update.effective_user else "telegram_user"
        await update.message.chat.send_action("typing")

        try:
            if self.agentic_rag_service is None:
                await update.message.reply_text("RAG service unavailable.")
                return

            result = await self.agentic_rag_service.ask(query=query, user_id=user_id)
            await self._send_agentic_answer(update, result)

        except Exception as e:
            logger.error(f"Question handling failed: {e}", exc_info=True)
            await update.message.reply_text("Sorry, something went wrong answering that.")

    async def _send_agentic_answer(self, update: Update, result: dict) -> None:
        """Format and send agentic RAG response."""
        answer = result.get("answer", "No answer generated.")
        sources = result.get("sources", [])

        message = f"*Answer:*\n{answer}\n"

        if sources:
            message += "\n*Sources:*\n"
            for idx, source in enumerate(sources[:5], 1):
                if isinstance(source, dict):
                    arxiv_id = source.get("arxiv_id", "")
                    title = source.get("title", "")
                    label = title if title else arxiv_id
                    link = source.get("url") or source_link(arxiv_id, kind="abs")
                    message += f"{idx}. [{label}]({link})\n" if link.startswith("http") else f"{idx}. {label} ({link})\n"
                else:
                    message += f"{idx}. {source}\n"

        rewritten = result.get("rewritten_query")
        if rewritten and rewritten != result.get("query", ""):
            message += f"\n_Query refined to: {rewritten}_"

        try:
            await update.message.reply_text(message, parse_mode="Markdown", disable_web_page_preview=True)
        except Exception:
            await update.message.reply_text(answer, disable_web_page_preview=True)
