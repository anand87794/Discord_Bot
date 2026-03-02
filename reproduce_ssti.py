import asyncio
import os
from cheatsheet_module import search_topics, get_topics

async def test():
    print("Testing search_topics('ssti')...")
    topics = await get_topics()
    print(f"Total topics fetched: {len(topics)}")
    
    # Check if 'Server Side Template Injection' is in topics
    found = False
    for t in topics:
        if t['name'] == 'Server Side Template Injection':
            found = True
            print("Found 'Server Side Template Injection' in topics list.")
            break
    if not found:
        print("CRITICAL: 'Server Side Template Injection' NOT found in topics list!")
        # Print first 5 topics to see what they look like
        print("First 5 topics:", [t['name'] for t in topics[:5]])

    results = await search_topics("ssti")
    print(f"Search results for 'ssti': {len(results)}")
    for r in results:
        print(f" - {r['name']} ({r['path']})")

if __name__ == "__main__":
    asyncio.run(test())
