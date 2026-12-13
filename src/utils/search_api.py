#!/usr/bin/env python3
"""
Search API Module
-------------

Provides search capabilities using DuckDuckGo and download functionality.
"""

import concurrent.futures
import hashlib
import json
import logging
import os
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Type, Union

import requests


# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("search-api")

# Default download directory
DEFAULT_DOWNLOAD_DIR = os.path.join(os.getcwd(), "downloads")

# Default user agent
DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"

# DuckDuckGo search types
SEARCH_TYPES = ["text", "news", "images", "videos", "suggestions"]


class SearchClient:
    """Client for performing searches and downloading content"""

    def __init__(
        self,
        download_dir: str = DEFAULT_DOWNLOAD_DIR,
        app_name: str = "innora_sentinel",
        timeout: int = 30,
        user_agent: str = DEFAULT_USER_AGENT,
        max_workers: int = 5,
    ):
        """
        Initialize search client

        Args:
            download_dir: Directory to save downloads
            app_name: Application name for DuckDuckGo t parameter
            timeout: Request timeout in seconds
            user_agent: User agent string for requests
            max_workers: Maximum number of concurrent download workers
        """
        self.download_dir = download_dir
        self.app_name = app_name
        self.timeout = timeout
        self.user_agent = user_agent
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})

        # Create download directory if it doesn't exist
        os.makedirs(download_dir, exist_ok=True)

        # Optional: check for duckduckgo_search library
        try:
            from duckduckgo_search import DDGS

            self.ddgs_available = True
            logger.info("duckduckgo_search library available")
        except ImportError:
            self.ddgs_available = False
            logger.warning("duckduckgo_search library not available. Using basic API.")

    def search(
        self,
        query: str,
        search_type: str = "text",
        region: str = "wt-wt",
        max_results: int = 10,
        time_period: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Perform a search using DuckDuckGo API

        Args:
            query: Search query
            search_type: Type of search (text, news, images, videos, suggestions)
            region: Region code for results
            max_results: Maximum number of results to return
            time_period: Time period for results (d, w, m)
                         d = day, w = week, m = month

        Returns:
            List of search results
        """
        if search_type not in SEARCH_TYPES:
            raise ValueError(f"Invalid search type: {search_type}. Must be one of {SEARCH_TYPES}")

        if self.ddgs_available and search_type != "suggestions":
            # Use the duckduckgo_search library if available
            return self._search_with_ddgs(query, search_type, region, max_results, time_period)
        # Fall back to basic API
        return self._search_with_basic_api(query, search_type, region, max_results)

    def _search_with_ddgs(
        self,
        query: str,
        search_type: str,
        region: str,
        max_results: int,
        time_period: Optional[str],
    ) -> List[Dict[str, Any]]:
        """Use duckduckgo_search library for more advanced searches"""
        from duckduckgo_search import DDGS

        results = []
        try:
            with DDGS() as ddgs:
                # Prepare kwargs for the search
                kwargs = {"keywords": query, "region": region, "max_results": max_results}

                # Add time period if specified
                if time_period:
                    kwargs["timelimit"] = time_period

                # Call the appropriate search method
                if search_type == "text":
                    raw_results = ddgs.text(**kwargs)
                elif search_type == "news":
                    raw_results = ddgs.news(**kwargs)
                elif search_type == "images":
                    raw_results = ddgs.images(**kwargs)
                elif search_type == "videos":
                    raw_results = ddgs.videos(**kwargs)
                else:
                    raise ValueError(f"Unsupported search type for DDGS: {search_type}")

                # Convert results to a list
                results = list(raw_results)
                logger.info(f"Found {len(results)} results for query: {query}")

        except Exception as e:
            logger.error(f"DDGS search failed: {e!s}")
            # Fall back to basic API
            results = self._search_with_basic_api(query, search_type, region, max_results)

        return results

    def _search_with_basic_api(
        self, query: str, search_type: str, region: str, max_results: int
    ) -> List[Dict[str, Any]]:
        """Use basic DuckDuckGo API for searches"""
        if search_type != "text" and search_type != "suggestions":
            logger.warning(
                f"Basic API only supports 'text' and 'suggestions' search types. Using 'text' instead of '{search_type}'"
            )
            search_type = "text"

        # Construct the URL
        base_url = "https://api.duckduckgo.com/"
        params = {"q": query, "format": "json", "t": self.app_name, "kl": region}

        # For suggestions, use a different endpoint
        if search_type == "suggestions":
            base_url = "https://duckduckgo.com/ac/"
            params = {"q": query, "kl": region}

        url = f"{base_url}?{urllib.parse.urlencode(params)}"

        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()

            if search_type == "suggestions":
                # Suggestions returns a list directly
                data = response.json()
                # Extract just the phrases
                return [{"suggestion": item.get("phrase")} for item in data][:max_results]
            # Regular search returns a complex object
            data = response.json()
            results = []

            # Extract AbstractText if present
            if data.get("AbstractText"):
                results.append(
                    {
                        "title": data.get("Heading", "Abstract"),
                        "body": data.get("AbstractText"),
                        "url": data.get("AbstractURL", ""),
                        "source": "Abstract",
                    }
                )

            # Extract definitions if present
            if data.get("Definition"):
                results.append(
                    {
                        "title": "Definition",
                        "body": data.get("Definition"),
                        "url": data.get("DefinitionURL", ""),
                        "source": "Definition",
                    }
                )

            # Extract related topics
            related_topics = data.get("RelatedTopics", [])
            for topic in related_topics:
                if "Text" in topic:
                    results.append(
                        {
                            "title": topic.get("FirstURL", "").split("/")[-1].replace("_", " "),
                            "body": topic.get("Text", ""),
                            "url": topic.get("FirstURL", ""),
                            "source": "RelatedTopic",
                        }
                    )
                # Handle Topics with nested items
                if "Topics" in topic:
                    for subtopic in topic.get("Topics", []):
                        results.append(
                            {
                                "title": subtopic.get("FirstURL", "")
                                .split("/")[-1]
                                .replace("_", " "),
                                "body": subtopic.get("Text", ""),
                                "url": subtopic.get("FirstURL", ""),
                                "source": f"Topic: {topic.get('Name', 'Unknown')}",
                            }
                        )

            return results[:max_results]

        except Exception as e:
            logger.error(f"DuckDuckGo API search failed: {e!s}")
            return []

    def download_file(
        self, url: str, output_path: Optional[str] = None, overwrite: bool = False
    ) -> Dict[str, Any]:
        """
        Download a file from a URL

        Args:
            url: URL to download
            output_path: Path to save file (if None, uses the download_dir and extracts filename from URL)
            overwrite: Whether to overwrite existing file

        Returns:
            Dictionary with download results
        """
        start_time = time.time()

        try:
            # Determine output path if not provided
            if not output_path:
                # Try to extract filename from URL
                filename = self._extract_filename_from_url(url)
                output_path = os.path.join(self.download_dir, filename)

            # Check if file already exists
            if os.path.exists(output_path) and not overwrite:
                return {
                    "success": True,
                    "file_path": output_path,
                    "file_size": os.path.getsize(output_path),
                    "from_cache": True,
                    "elapsed": 0,
                    "url": url,
                }

            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            # Download with progress tracking for large files
            with self.session.get(url, stream=True, timeout=self.timeout) as response:
                response.raise_for_status()

                # Check content type and adjust filename if needed
                content_type = response.headers.get("Content-Type", "")
                output_path = self._adjust_extension_by_content_type(output_path, content_type)

                # Get content length if available
                total_size = int(response.headers.get("Content-Length", 0))

                # Download the file
                with open(output_path, "wb") as f:
                    downloaded_size = 0
                    for chunk in response.iter_content(chunk_size=8192):
                        if chunk:
                            f.write(chunk)
                            downloaded_size += len(chunk)

                # Calculate download speed
                elapsed = time.time() - start_time
                speed_bps = downloaded_size / elapsed if elapsed > 0 else 0

                return {
                    "success": True,
                    "file_path": output_path,
                    "file_size": downloaded_size,
                    "content_type": content_type,
                    "elapsed": elapsed,
                    "speed_bps": speed_bps,
                    "from_cache": False,
                    "url": url,
                }

        except Exception as e:
            logger.error(f"Download failed for {url}: {e!s}")
            return {
                "success": False,
                "error": str(e),
                "url": url,
                "elapsed": time.time() - start_time,
            }

    def batch_download(
        self, urls: List[str], output_dir: Optional[str] = None, overwrite: bool = False
    ) -> List[Dict[str, Any]]:
        """
        Download multiple files in parallel

        Args:
            urls: List of URLs to download
            output_dir: Directory to save files (if None, uses the default download_dir)
            overwrite: Whether to overwrite existing files

        Returns:
            List of dictionaries with download results
        """
        if output_dir:
            download_dir = output_dir
            os.makedirs(download_dir, exist_ok=True)
        else:
            download_dir = self.download_dir

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Create download tasks
            future_to_url = {}
            for url in urls:
                filename = self._extract_filename_from_url(url)
                output_path = os.path.join(download_dir, filename)
                future = executor.submit(self.download_file, url, output_path, overwrite)
                future_to_url[future] = url

            # Process results as they complete
            for future in concurrent.futures.as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    logger.error(f"Error in batch download for {url}: {e!s}")
                    results.append({"success": False, "error": str(e), "url": url})

        return results

    def search_and_download(
        self,
        query: str,
        search_type: str = "text",
        file_types: List[str] = None,
        max_downloads: int = 5,
        output_dir: Optional[str] = None,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        """
        Search for content and download matching files

        Args:
            query: Search query
            search_type: Type of search (text, news, images, videos)
            file_types: List of file extensions to download (e.g., ["pdf", "apk"])
            max_downloads: Maximum number of files to download
            output_dir: Directory to save files
            overwrite: Whether to overwrite existing files

        Returns:
            Dictionary with search results and download information
        """
        if file_types is None:
            file_types = []

        # Add file type constraints to query
        search_query = query
        if file_types:
            file_type_terms = " OR ".join([f"filetype:{ft}" for ft in file_types])
            if len(file_types) > 1:
                search_query = f"{query} ({file_type_terms})"
            else:
                search_query = f"{query} {file_type_terms}"

        # Search for content
        search_results = self.search(
            query=search_query,
            search_type=search_type,
            max_results=max_downloads
            * 2,  # Get more results than needed in case some downloads fail
        )

        # Extract URLs to download
        urls_to_download = []
        for result in search_results:
            # Get URL from the appropriate field based on search type
            if search_type == "images":
                url = result.get("image")
            elif search_type == "videos":
                url = result.get("content")
            else:
                url = result.get("url") or result.get("href")

            if not url:
                continue

            # Check if URL matches requested file types
            if file_types:
                # Extract extension from URL
                ext = url.split(".")[-1].lower()
                if ext in file_types:
                    urls_to_download.append(url)
            else:
                # If no file types specified, include all URLs
                urls_to_download.append(url)

            # Break if we have enough URLs
            if len(urls_to_download) >= max_downloads:
                break

        # Download files
        download_results = self.batch_download(
            urls=urls_to_download[:max_downloads], output_dir=output_dir, overwrite=overwrite
        )

        return {
            "search_query": search_query,
            "search_results": search_results,
            "download_results": download_results,
            "successful_downloads": sum(1 for r in download_results if r.get("success", False)),
        }

    def _extract_filename_from_url(self, url: str) -> str:
        """Extract a valid filename from a URL"""
        # Try to extract filename from the URL path
        parsed_url = urllib.parse.urlparse(url)
        path = parsed_url.path

        # Get the last path component
        filename = os.path.basename(path)

        # If empty or no extension, use URL hash
        if not filename or "." not in filename:
            # Generate a hash-based filename
            url_hash = hashlib.md5(url.encode()).hexdigest()[:10]  # nosec B324

            # Try to determine file type from content-type with a HEAD request
            try:
                response = self.session.head(url, timeout=self.timeout)
                content_type = response.headers.get("Content-Type", "")
                extension = self._get_extension_from_content_type(content_type)
                filename = f"download_{url_hash}{extension}"
            except Exception:
                # Default to .bin if we can't determine content type
                filename = f"download_{url_hash}.bin"

        # Remove URL parameters if present
        if "?" in filename:
            filename = filename.split("?")[0]

        # Sanitize filename to remove invalid characters
        filename = re.sub(r'[\\/*?:"<>|]', "", filename)

        return filename

    def _get_extension_from_content_type(self, content_type: str) -> str:
        """Get file extension from content type"""
        content_type = content_type.lower().split(";")[0].strip()

        # Map of common content types to extensions
        content_type_map = {
            "application/pdf": ".pdf",
            "application/zip": ".zip",
            "application/vnd.android.package-archive": ".apk",
            "application/octet-stream": ".bin",
            "application/json": ".json",
            "application/xml": ".xml",
            "text/plain": ".txt",
            "text/html": ".html",
            "text/csv": ".csv",
            "image/jpeg": ".jpg",
            "image/png": ".png",
            "image/gif": ".gif",
            "image/webp": ".webp",
            "audio/mpeg": ".mp3",
            "video/mp4": ".mp4",
            "video/webm": ".webm",
        }

        return content_type_map.get(content_type, ".bin")

    def _adjust_extension_by_content_type(self, file_path: str, content_type: str) -> str:
        """Adjust file extension based on content type if needed"""
        # Check if the file has an extension
        if "." not in os.path.basename(file_path):
            # Add extension based on content type
            extension = self._get_extension_from_content_type(content_type)
            return f"{file_path}{extension}"

        # If file has an extension, check if it matches the content type
        current_ext = os.path.splitext(file_path)[1].lower()
        detected_ext = self._get_extension_from_content_type(content_type)

        # Special case for APK files often served as application/octet-stream
        if content_type == "application/vnd.android.package-archive" and current_ext != ".apk":
            return f"{os.path.splitext(file_path)[0]}.apk"

        # If no extension or generic .bin extension, but we have a more specific type
        if (not current_ext or current_ext == ".bin") and detected_ext != ".bin":
            return f"{os.path.splitext(file_path)[0]}{detected_ext}"

        return file_path


# Example usage
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="DuckDuckGo Search and Download CLI")
    parser.add_argument("--query", required=True, help="Search query")
    parser.add_argument("--type", choices=SEARCH_TYPES, default="text", help="Search type")
    parser.add_argument("--region", default="wt-wt", help="Region code")
    parser.add_argument("--max", type=int, default=10, help="Maximum results")
    parser.add_argument("--download", action="store_true", help="Download matching files")
    parser.add_argument("--file-types", nargs="+", help="File types to download")
    parser.add_argument("--output-dir", help="Download directory")

    args = parser.parse_args()

    client = SearchClient(download_dir=args.output_dir or DEFAULT_DOWNLOAD_DIR)

    if args.download:
        results = client.search_and_download(
            query=args.query,
            search_type=args.type,
            file_types=args.file_types,
            max_downloads=args.max,
            output_dir=args.output_dir,
        )
        print(f"Search completed: {len(results['search_results'])} results")
        print(f"Downloads: {results['successful_downloads']} successful")
        for download in results["download_results"]:
            if download.get("success"):
                print(f"  ✓ {download.get('file_path')} ({download.get('file_size', 0)} bytes)")
            else:
                print(f"  ✗ {download.get('url')} - {download.get('error')}")
    else:
        results = client.search(
            query=args.query, search_type=args.type, region=args.region, max_results=args.max
        )
        print(f"Found {len(results)} results:")
        for i, result in enumerate(results, 1):
            if args.type == "text" or args.type == "news":
                print(f"\n{i}. {result.get('title', 'N/A')}")
                print(f"   URL: {result.get('url') or result.get('href', 'N/A')}")
                print(f"   {result.get('body', '')[:150]}...")
            elif args.type == "images":
                print(f"\n{i}. {result.get('title', 'N/A')}")
                print(f"   URL: {result.get('image', 'N/A')}")
                print(f"   Source: {result.get('source', 'N/A')}")
            elif args.type == "videos":
                print(f"\n{i}. {result.get('title', 'N/A')}")
                print(f"   URL: {result.get('content', 'N/A')}")
                print(f"   Source: {result.get('publisher', 'N/A')}")
            elif args.type == "suggestions":
                print(f"{i}. {result.get('suggestion', 'N/A')}")
