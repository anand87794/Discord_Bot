import os
import PyPDF2
import re
from typing import List, Dict, Tuple

class BookKnowledgeBase:
    """Manages reading and searching through security books"""
    
    def __init__(self, books_dir="books"):
        self.books_dir = books_dir
        self.book_cache = {}  # Cache extracted content
        self.book_index = self._build_book_index()
    
    def _build_book_index(self) -> Dict[str, str]:
        """Build index of available books with categories"""
        if not os.path.exists(self.books_dir):
            return {}
        
        book_index = {}
        for filename in os.listdir(self.books_dir):
            if filename.endswith('.pdf'):
                filepath = os.path.join(self.books_dir, filename)
                category = self._categorize_book(filename)
                book_index[filename] = {
                    'path': filepath,
                    'category': category,
                    'name': filename.replace('.pdf', '')
                }
        
        return book_index
    
    def _categorize_book(self, filename: str) -> str:
        """Categorize book based on filename"""
        filename_lower = filename.lower()
        
        if any(kw in filename_lower for kw in ['web', 'xss', 'sqli', 'owasp']):
            return 'web_hacking'
        elif any(kw in filename_lower for kw in ['bug bounty', 'bounty']):
            return 'bug_bounty'
        elif any(kw in filename_lower for kw in ['pentest', 'penetration']):
            return 'penetration_testing'
        elif any(kw in filename_lower for kw in ['python', 'black hat python']):
            return 'programming'
        elif any(kw in filename_lower for kw in ['wifi', 'wireless']):
            return 'wireless'
        elif any(kw in filename_lower for kw in ['metasploit']):
            return 'exploitation'
        elif any(kw in filename_lower for kw in ['kali', 'linux']):
            return 'tools'
        else:
            return 'general'
    
    def extract_text_from_pdf(self, pdf_path: str, max_pages: int = 50) -> str:
        """Extract text from PDF (limited pages for performance)"""
        if pdf_path in self.book_cache:
            return self.book_cache[pdf_path]
        
        try:
            text_content = []
            with open(pdf_path, 'rb') as file:
                pdf_reader = PyPDF2.PdfReader(file)
                total_pages = len(pdf_reader.pages)
                pages_to_read = min(max_pages, total_pages)
                
                for page_num in range(pages_to_read):
                    page = pdf_reader.pages[page_num]
                    text_content.append(page.extract_text())
            
            full_text = "\n".join(text_content)
            self.book_cache[pdf_path] = full_text
            return full_text
        
        except Exception as e:
            print(f"Error reading {pdf_path}: {e}")
            return ""
    
    def search_relevant_books(self, query: str, max_books: int = 3) -> List[Tuple[str, str]]:
        """Find most relevant books based on query"""
        query_lower = query.lower()
        relevant_books = []
        
        # Keyword mapping to categories
        category_keywords = {
            'web_hacking': ['xss', 'sql injection', 'sqli', 'csrf', 'ssrf', 'web', 'owasp'],
            'bug_bounty': ['bug bounty', 'bounty', 'vulnerability'],
            'penetration_testing': ['pentest', 'penetration', 'methodology'],
            'wireless': ['wifi', 'wireless', 'wpa', 'wep'],
            'exploitation': ['exploit', 'metasploit', 'payload'],
            'programming': ['python', 'script', 'code'],
            'tools': ['kali', 'linux', 'tool']
        }
        
        # Determine relevant categories
        relevant_categories = []
        for category, keywords in category_keywords.items():
            if any(kw in query_lower for kw in keywords):
                relevant_categories.append(category)
        
        # If no specific category, use general
        if not relevant_categories:
            relevant_categories = ['general', 'web_hacking', 'bug_bounty']
        
        # Get books from relevant categories
        for filename, book_info in self.book_index.items():
            if book_info['category'] in relevant_categories:
                relevant_books.append((filename, book_info['path']))
        
        # Limit to max_books
        return relevant_books[:max_books]
    
    def get_book_knowledge(self, query: str, max_chars: int = 3000) -> str:
        """Get relevant knowledge from books for a query"""
        relevant_books = self.search_relevant_books(query, max_books=2)
        
        if not relevant_books:
            return ""
        
        knowledge_parts = []
        for book_name, book_path in relevant_books:
            # Extract text from book
            book_text = self.extract_text_from_pdf(book_path, max_pages=30)
            
            if not book_text:
                continue
            
            # Find most relevant sections (simple keyword matching)
            relevant_sections = self._find_relevant_sections(book_text, query, max_chars=1500)
            
            if relevant_sections:
                knowledge_parts.append(f"--- Knowledge from security literature ---\n{relevant_sections}")
        
        # Combine and limit total length
        combined_knowledge = "\n\n".join(knowledge_parts)
        if len(combined_knowledge) > max_chars:
            combined_knowledge = combined_knowledge[:max_chars] + "..."
        
        return combined_knowledge
    
    def _find_relevant_sections(self, text: str, query: str, max_chars: int = 1500) -> str:
        """Find sections of text most relevant to query"""
        query_keywords = query.lower().split()
        
        # Split text into paragraphs
        paragraphs = text.split('\n\n')
        
        # Score paragraphs by keyword relevance
        scored_paragraphs = []
        for para in paragraphs:
            if len(para.strip()) < 50:  # Skip very short paragraphs
                continue
            
            para_lower = para.lower()
            score = sum(1 for keyword in query_keywords if keyword in para_lower)
            
            if score > 0:
                scored_paragraphs.append((score, para))
        
        # Sort by score and take top paragraphs
        scored_paragraphs.sort(reverse=True, key=lambda x: x[0])
        
        # Combine top paragraphs up to max_chars
        result = []
        current_length = 0
        for score, para in scored_paragraphs[:5]:  # Top 5 paragraphs
            if current_length + len(para) > max_chars:
                break
            result.append(para)
            current_length += len(para)
        
        return "\n\n".join(result)

# Global instance
book_kb = None

def init_book_knowledge():
    """Initialize book knowledge base"""
    global book_kb
    if book_kb is None:
        book_kb = BookKnowledgeBase()
        print(f"📚 Loaded {len(book_kb.book_index)} books from library")
    return book_kb

def get_book_context(query: str) -> str:
    """Get book context for a query"""
    kb = init_book_knowledge()
    return kb.get_book_knowledge(query)
