"""
crawler.py
Discovers pages, forms, and input fields within a target web application.
This is the reconnaissance phase — everything the scanner tests later
depends on what the crawler finds here.
"""

import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup


class Crawler:
    def __init__(self, base_url, max_pages=50, session=None):
        self.base_url = base_url
        self.max_pages = max_pages
        self.visited = set()
        self.forms = []          # list of dicts: {page, action, method, inputs}
        self.session = session or requests.Session()
        self.domain = urlparse(base_url).netloc

    def _is_internal(self, url):
        return urlparse(url).netloc in ("", self.domain)

    def crawl(self):
        queue = [self.base_url]

        while queue and len(self.visited) < self.max_pages:
            url = queue.pop(0)
            if url in self.visited:
                continue

            try:
                resp = self.session.get(url, timeout=8)
            except requests.RequestException:
                continue

            self.visited.add(url)

            if "text/html" not in resp.headers.get("Content-Type", ""):
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            # Extract forms + inputs
            for form in soup.find_all("form"):
                action = form.get("action") or url
                full_action = urljoin(url, action)
                method = (form.get("method") or "get").lower()

                inputs = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name")
                    if name:
                        inputs.append({
                            "name": name,
                            "type": inp.get("type", "text"),
                        })

                self.forms.append({
                    "page": url,
                    "action": full_action,
                    "method": method,
                    "inputs": inputs,
                })

            # Extract internal links to keep crawling
            for link in soup.find_all("a", href=True):
                full_link = urljoin(url, link["href"])
                full_link = full_link.split("#")[0]  # strip fragments
                if self._is_internal(full_link) and full_link not in self.visited:
                    queue.append(full_link)

        return {
            "pages_visited": list(self.visited),
            "forms": self.forms,
        }