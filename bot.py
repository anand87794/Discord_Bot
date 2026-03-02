import sys
import os
import re
import asyncio
import traceback
import discord
from discord.ext import commands
from discord import app_commands
from dotenv import load_dotenv

# Fix Windows console encoding
if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    try: sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except: pass

from utils.ai_utils import init_client, generate_ai_response, send_structured_ai_response, is_security_related, get_payload_context
from utils.recon_helpers import detect_domain_intent, send_recon_embeds
from recon_tools import clean_domain, full_recon
from book_knowledge import init_book_knowledge, get_book_context
from cheatsheet_module import init_cheatsheet
from tools_resources import init_tools_module
from privesc_helper import init_privesc_module

load_dotenv()
DISCORD_TOKEN = os.getenv('DISCORD_TOKEN')
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')

init_client(GEMINI_API_KEY)

intents = discord.Intents.default()
intents.message_content = True
intents.reactions = True
bot = commands.Bot(command_prefix='!', intents=intents)

EXTENSIONS = [
    'commands.core',
    'commands.recon',
    'commands.ai',
    'commands.learning',
    'commands.exploits',
    'commands.books'
]

async def load_extensions():
    for ext in EXTENSIONS:
        try:
            await bot.load_extension(ext)
            print(f"📦 Loaded extension: {ext}")
        except Exception as e:
            print(f"❌ Failed to load extension {ext}: {e}")

@bot.event
async def on_ready():
    print(f'{bot.user} is online! ✅')
    await load_extensions()
    
    # Initialize background modules
    init_book_knowledge()
    init_cheatsheet()
    init_tools_module()
    init_privesc_module()
    
    from ctf_labs import init_labs
    asyncio.create_task(init_labs())
    
    from fallback_search import init_fallback_search
    init_fallback_search()
    
    try:
        synced = await bot.tree.sync()
        print(f'✅ Synced {len(synced)} slash commands!')
    except Exception as e:
        print(f'⚠️ Sync failed: {e}')

@bot.event
async def on_message(message):
    if message.author == bot.user:
        return
    
    if bot.user.mentioned_in(message):
        async with message.channel.typing():
            try:
                user_message = message.content.replace(f'<@{bot.user.id}>', '').strip()
                if not user_message:
                    return await message.reply("Kuch poochho! 😊")
                
                domain_detected = detect_domain_intent(user_message)
                if domain_detected:
                    clean = clean_domain(domain_detected)
                    await message.reply(f"🔍 **Domain detected!** Running full recon on `{clean}`...")
                    result = await full_recon(domain_detected)
                    await send_recon_embeds(message.channel, result)
                    return
                
                prompt = user_message
                if is_security_related(user_message):
                    payload_ctx, _ = await get_payload_context(user_message)
                    book_ctx = get_book_context(user_message)
                    combined = []
                    if payload_ctx: combined.append(f"Payloads:\n{payload_ctx}")
                    if book_ctx: combined.append(f"Books:\n{book_ctx}")
                    if combined:
                        prompt = f"Context:\n{chr(10).join(combined)}\n\nQuestion: {user_message}"
                
                response, _ = await generate_ai_response(prompt, message.channel.id)
                title = f"🤖 {user_message[:60]}..." if len(user_message) > 60 else f"🤖 {user_message}"
                await send_structured_ai_response(message, title, response)
                
            except Exception as e:
                await message.reply(f"❌ Error: {e}")
                traceback.print_exc()
    
    await bot.process_commands(message)

@bot.command()
@commands.has_permissions(administrator=True)
async def sync(ctx):
    """Syncs slash commands to the current guild for instant updates (Admin only)"""
    msg = await ctx.send("⌛ Wiping and Syncing Slash Commands instantly to this server...")
    try:
        # Clear the guild cache first
        bot.tree.clear_commands(guild=ctx.guild)
        await bot.tree.sync(guild=ctx.guild)
        
        # Then copy global commands and sync again
        bot.tree.copy_global_to(guild=ctx.guild)
        synced = await bot.tree.sync(guild=ctx.guild)
        
        await msg.edit(content=f"✅ Hard Synced {len(synced)} Slash Commands instantly to this server! (Please restart your Discord app if they still don't show)")
    except Exception as e:
        await msg.edit(content=f"❌ Sync failed: {e}")

if __name__ == "__main__":
    if not DISCORD_TOKEN:
        print("❌ Error: DISCORD_TOKEN missing!")
    else:
        bot.run(DISCORD_TOKEN)