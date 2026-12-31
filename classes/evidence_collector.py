import asyncio
import hashlib
import os
import platform
import re
import shutil
import subprocess


def evidence_filename(domain, reason, nameserver):
    """
    A file name that stays inside the evidence folder. The domain comes from DNS
    answers, so it is not trusted. A name that had to be changed or cut gets a
    hash of the original, so two different names cannot share a file.
    """
    stem = f"{domain}_{reason}_{nameserver or 'system'}"
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", stem)[:200]
    if safe != stem:
        safe += "_" + hashlib.sha256(stem.encode()).hexdigest()[:8]
    return f"{safe}.txt"


class EvidenceCollector:
    def __init__(self, env_manager):
        self.env_manager = env_manager

    @staticmethod
    def check_tools_availability():
        if platform.system() == "Windows":
            nslookup_available = (
                subprocess.run(
                    ["where", "nslookup"], capture_output=True, text=True
                ).returncode
                == 0
            )
            dig_available = (
                subprocess.run(
                    ["where", "dig"], capture_output=True, text=True
                ).returncode
                == 0
            )
        else:
            nslookup_available = shutil.which("nslookup") is not None
            dig_available = shutil.which("dig") is not None

        return nslookup_available, dig_available

    async def save_and_log_dns_result(
        self, result, domain, nameserver, reason, evidence_dir, command_name
    ):
        stdout, stderr = await result.communicate()
        content = stdout.decode() + "\n" + stderr.decode()
        filename = os.path.join(
            evidence_dir, evidence_filename(domain, reason, nameserver)
        )
        await self.env_manager.write_to_file(filename, content)
        self.env_manager.log_info(
            f"{command_name} result saved for domain {domain} using nameserver {nameserver}"
        )

    async def perform_nslookup(self, domain, nameserver, reason, evidence_dir):
        # nslookup has no way to say "this is a name, not an option".
        if domain.startswith("-"):
            self.env_manager.log_error(
                f"No nslookup evidence: {domain!r} looks like an option"
            )
            return
        result = await asyncio.create_subprocess_exec(
            "nslookup",
            domain,
            *([nameserver] if nameserver else []),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await self.save_and_log_dns_result(
            result, domain, nameserver, reason, evidence_dir, "nslookup"
        )

    async def perform_dig(self, domain, nameserver, reason, evidence_dir):
        result = await asyncio.create_subprocess_exec(
            "dig",
            *([f"@{nameserver}"] if nameserver else []),
            "-q",
            domain,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await self.save_and_log_dns_result(
            result, domain, nameserver, reason, evidence_dir, "dig"
        )

    async def perform_dns_evidence(self, domain, nameserver, reason, evidence_dir):
        nslookup_available, dig_available = self.check_tools_availability()

        if platform.system() == "Windows":
            if nslookup_available:
                await self.perform_nslookup(domain, nameserver, reason, evidence_dir)
            else:
                self.env_manager.log_error(
                    f"nslookup not available on Windows system for domain {domain}"
                )
        else:
            if dig_available:
                await self.perform_dig(domain, nameserver, reason, evidence_dir)
            elif nslookup_available:
                await self.perform_nslookup(domain, nameserver, reason, evidence_dir)
            else:
                self.env_manager.log_error(
                    f"Neither dig nor nslookup available on non-Windows system for domain {domain}"
                )
