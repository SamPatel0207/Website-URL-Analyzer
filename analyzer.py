import requests
import socket
import ssl
import datetime
from urllib.parse import urlparse


class WebsiteSecurityAnalyzer:

    def __init__(self, url):
        self.url = url.strip()

        if not self.url.startswith(("http://", "https://")):
            self.url = "https://" + self.url

        self.score = 100
        self.weak_points = []
        self.suggestions = []
        self.results = {}

    def host(self):
        return urlparse(self.url).netloc

    # HTTPS
    def check_https(self):
        if self.url.startswith("https://"):
            self.results["HTTPS"] = "Enabled"
        else:
            self.results["HTTPS"] = "Disabled"
            self.score -= 20
            self.weak_points.append(
                "HTTPS not enabled"
            )
            self.suggestions.append(
                "Use HTTPS websites only."
            )

    # IP
    def check_ip(self):
        try:
            ip = socket.gethostbyname(
                self.host()
            )
            self.results["IP Address"] = ip
        except:
            self.results["IP Address"] = "Unavailable"

    # SSL
    def check_ssl(self):
        try:
            context = ssl.create_default_context()

            with socket.create_connection(
                (self.host(), 443),
                timeout=5
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=self.host()
                ) as secure:

                    cert = secure.getpeercert()

                    self.results["SSL"] = "Valid"

                    expiry = datetime.datetime.strptime(
                        cert["notAfter"],
                        "%b %d %H:%M:%S %Y %Z"
                    )

                    self.results[
                        "SSL Expiry"
                    ] = expiry.strftime(
                        "%d-%m-%Y"
                    )

        except:
            self.results["SSL"] = "Invalid"

            self.score -= 20

            self.weak_points.append(
                "Invalid SSL Certificate"
            )

            self.suggestions.append(
                "Avoid entering sensitive information."
            )

    # Website analysis
    def check_site(self):
        try:
            response = requests.get(
                self.url,
                timeout=8
            )

            self.results[
                "Status Code"
            ] = response.status_code

            self.results[
                "Server"
            ] = response.headers.get(
                "Server",
                "Unknown"
            )

            self.results[
                "Response Time"
            ] = str(
                round(
                    response.elapsed.total_seconds(),
                    2
                )
            ) + " sec"

            headers = [
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
                "Referrer-Policy"
            ]

            missing = []

            for h in headers:

                if h in response.headers:
                    self.results[h] = "Present"
                else:
                    self.results[h] = "Missing"
                    missing.append(h)

            if missing:

                self.score -= min(
                    len(missing) * 5,
                    30
                )

                self.weak_points.append(
                    "Missing Security Headers"
                )

                self.suggestions.append(
                    "Implement recommended security headers."
                )

        except Exception as e:

            self.results[
                "Status"
            ] = "Offline/Error"

            self.results[
                "Error"
            ] = str(e)

            self.score = 0

    # Verdict
    def verdict(self):

        if self.score >= 90:
            return "SAFE"

        if self.score >= 70:
            return "MOSTLY SAFE"

        if self.score >= 50:
            return "USE WITH CAUTION"

        return "UNSAFE"

    # Main analysis
    def analyze(self):

        self.results["URL"] = self.url
        self.results["Domain"] = self.host()

        self.check_https()
        self.check_ip()
        self.check_ssl()
        self.check_site()

        self.results[
            "Security Score"
        ] = max(self.score, 0)

        self.results[
            "Weak Points"
        ] = self.weak_points or [
            "None detected"
        ]

        self.results[
            "Suggestions"
        ] = self.suggestions or [
            "Website appears secure."
        ]

        self.results[
            "Verdict"
        ] = self.verdict()

        return self.results


if __name__ == "__main__":
    url = input("Enter URL: ")

    analyzer = WebsiteSecurityAnalyzer(url)

    result = analyzer.analyze()

    for k, v in result.items():
        print(f"{k}: {v}")
