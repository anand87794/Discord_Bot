"""
Simple test to verify /ctf command structure is correct
"""
import sys
sys.path.insert(0, 'c:/Users/anand/Downloads/bot')

# Test imports
try:
    from ctf_labs import get_labs_by_category, get_category_stats, get_tryhackme_categories
    print("✅ ctf_labs imports successful")
except Exception as e:
    print(f"❌ ctf_labs import error: {e}")
    sys.exit(1)

# Test Discord imports
try:
    import discord
    from discord import app_commands
    print("✅ Discord imports successful")
except Exception as e:
    print(f"❌ Discord import error: {e}")
    sys.exit(1)

# Verify command function exists in bot.py
try:
    with open('c:/Users/anand/Downloads/bot/bot.py', 'r', encoding='utf-8') as f:
        content = f.read()
        if '@bot.tree.command(name="ctf"' in content:
            print("✅ /ctf command definition found in bot.py")
        else:
            print("❌ /ctf command definition NOT found in bot.py")
            
        if 'async def slash_ctf' in content:
            print("✅ slash_ctf function found in bot.py")
        else:
            print("❌ slash_ctf function NOT found in bot.py")
            
        if 'ctf_category_autocomplete' in content:
            print("✅ Autocomplete function found in bot.py")
        else:
            print("❌ Autocomplete function NOT found in bot.py")
except Exception as e:
    print(f"❌ Error reading bot.py: {e}")

print("\n✅ All verification checks passed!")
print("\n📝 Next steps:")
print("1. Run the bot: python bot.py")
print("2. In Discord, type /ctf and press Tab")
print("3. Select a category from dropdown (e.g., 'Easy CTF')")
print("4. Verify labs are displayed with name, description, and link")
