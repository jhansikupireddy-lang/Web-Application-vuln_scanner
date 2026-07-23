"""
crawler.py
Discovers pages, forms, and input fields within a target web application.
This is the reconnaissance phase — everything the scanner tests later
depends on what the crawler finds here.
"""

import time
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup


class Crawler:
    def __init__(self, base_url, max_pages=50, session=None, timeout=8.0, delay=0.0):
        self.base_url = base_url.rstrip("/") or base_url
        self.max_pages = max_pages
        self.visited = set()
        self.forms = []
        self.session = session or requests.Session()
        self.timeout = timeout
        self.delay = delay
        self.domain = urlparse(base_url).netloc

    def _is_internal(self, url):
        return urlparse(url).netloc in ("", self.domain)

    def _record_form(self, page_url, form, source_url):
        action = form.get("action") or source_url
        full_action = urljoin(source_url, action)
        method = (form.get("method") or "get").lower()

        inputs = []
        seen_names = set()
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name or name in seen_names:
                continue
            seen_names.add(name)
            inputs.append({
                "name": name,
                "type": inp.get("type", "text"),
            })

        if not inputs:
            return

        self.forms.append({
            "page": page_url,
            "action": full_action,
            "method": method,
            "inputs": inputs,
        })

    def crawl(self):
        queue = [self.base_url]

        while queue and len(self.visited) < self.max_pages:
            url = queue.pop(0)
            if url in self.visited:
                continue

            try:
                if self.delay > 0:
                    time.sleep(self.delay)
                resp = self.session.get(url, timeout=self.timeout)
            except requests.RequestException:
                continue

            self.visited.add(url)

            content_type = resp.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            for form in soup.find_all("form"):
                self._record_form(url, form, url)

            for link in soup.find_all("a", href=True):
                full_link = urljoin(url, link["href"])
                full_link = full_link.split("#")[0]
                if self._is_internal(full_link) and full_link not in self.visited and full_link not in queue:
                    queue.append(full_link)

        return {
            "pages_visited": list(self.visited),
            "forms": self.forms,
        }