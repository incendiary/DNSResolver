import logging
import os

from classes.custom_exceptions import OutputWriteError


class OutputManager:
    """Creates the output directory structure and handles async file writes."""

    def __init__(self, base_output_dir, timestamp, evidence=False):
        self._logger = logging.getLogger("DNSResolver")
        self.output_dir = os.path.join(base_output_dir, timestamp)
        os.makedirs(base_output_dir, exist_ok=True)
        # Never reuse a folder: a second run in the same second would empty it.
        attempt = 1
        while True:
            try:
                os.mkdir(self.output_dir)
                break
            except FileExistsError:
                attempt += 1
                self.output_dir = os.path.join(
                    base_output_dir, f"{timestamp}_{attempt}"
                )
        self.output_files = self._build_output_files(timestamp, evidence)
        self._create_all()

    def _build_output_files(self, timestamp, evidence):
        d = self.output_dir
        files = {
            "standard": {
                "resolved": os.path.join(d, f"resolution_results_{timestamp}.txt"),
                "unresolved": os.path.join(d, f"unresolved_results_{timestamp}.txt"),
                "csp": os.path.join(d, f"csp_matches_{timestamp}.txt"),
                "takeover": os.path.join(d, f"takeover_candidates_{timestamp}.txt"),
                "environment": os.path.join(d, f"environment_results_{timestamp}.json"),
            }
        }
        if evidence:
            files["evidence"] = {"dns": os.path.join(d, "evidence", "dns")}
        return files

    def _create_all(self):
        for path in self.output_files.get("standard", {}).values():
            self._create(path)
        if "evidence" in self.output_files:
            for path in self.output_files["evidence"].values():
                self._create(path)

    def _create(self, path):
        _, ext = os.path.splitext(path)
        try:
            if not ext:
                os.makedirs(path, exist_ok=True)
            else:
                with open(path, "w", encoding="utf-8"):
                    pass
        except OSError as error:
            message = f"Unable to create required output {path}: {error}"
            self._logger.error(message)
            raise OutputWriteError(message) from error

    async def write_to_file(self, file_path, content):
        try:
            with open(file_path, "a", encoding="utf-8") as f:
                f.write(content + "\n")
        except OSError as error:
            message = f"Failed to write required output {file_path}: {error}"
            self._logger.error(message)
            raise OutputWriteError(message) from error


def write_sorted_atomic(path, lines):
    """Replace `path` with `lines` in sorted order, via a temporary file."""
    temporary = f"{path}.tmp"
    try:
        with open(temporary, "w", encoding="utf-8") as f:
            f.writelines(f"{line}\n" for line in sorted(lines))
        os.replace(temporary, path)
    except OSError as error:
        raise OutputWriteError(
            f"Failed to write required output {path}: {error}"
        ) from error
