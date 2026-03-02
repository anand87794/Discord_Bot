import asyncio
import sys
sys.path.insert(0, 'c:/Users/anand/Downloads/bot')

from ctf_labs import init_labs, get_tryhackme_categories, get_labs_by_category

async def test_ctf_labs():
    # Initialize labs
    await init_labs()
    
    # Get categories
    print('\n=== TryHackMe Categories ===')
    cats = get_tryhackme_categories()
    print(f'Total Categories: {len(cats)}\n')
    for c in cats:
        print(f'  - {c}')
    
    # Test Easy CTF
    print('\n=== Sample: Easy CTF Labs ===')
    labs = get_labs_by_category('Easy CTF', limit=5)
    print(f'Found {len(labs)} labs\n')
    for lab in labs:
        print(f'  • {lab["name"]}')
        print(f'    URL: {lab["url"]}')
        if lab.get('description'):
            print(f'    Desc: {lab["description"]}')
        print()
    
    # Test Web category
    print('\n=== Sample: Web Labs ===')
    labs = get_labs_by_category('Web', limit=5)
    print(f'Found {len(labs)} labs\n')
    for lab in labs:
        print(f'  • {lab["name"]}: {lab["url"]}')

if __name__ == '__main__':
    asyncio.run(test_ctf_labs())
