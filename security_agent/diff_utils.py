




from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field


@dataclass
class ChangedFile:
    path: str
    added_lines: set[int] = field(default_factory=set)  
    
    
    
    context_lines: set[int] = field(default_factory=set)

    def touches(self, start: int, end: int) -> bool:
        wanted = set(range(start, end + 1))
        return bool(wanted & (self.added_lines | self.context_lines))


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def get_diff(base_ref: str, head_ref: str = "HEAD") -> str:

    result = subprocess.run(
        ["git", "diff", "--unified=3", f"{base_ref}...{head_ref}"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git diff failed: {result.stderr.strip()}")
    return result.stdout


def parse_diff(diff_text: str, context_window: int = 3) -> dict[str, ChangedFile]:

    files: dict[str, ChangedFile] = {}
    current_file: ChangedFile | None = None
    new_line_no = 0

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            if path.startswith("b/"):
                path = path[2:]
            if path == "/dev/null":
                current_file = None
                continue
            current_file = files.setdefault(path, ChangedFile(path=path))
            continue

        if current_file is None:
            continue

        hunk_match = HUNK_RE.match(line)
        if hunk_match:
            new_line_no = int(hunk_match.group(1))
            continue

        if line.startswith("+") and not line.startswith("+++"):
            current_file.added_lines.add(new_line_no)
            for ctx in range(new_line_no - context_window, new_line_no + context_window + 1):
                if ctx > 0:
                    current_file.context_lines.add(ctx)
            new_line_no += 1
        elif line.startswith("-") and not line.startswith("---"):
            pass  
        else:
            new_line_no += 1

    return files


def changed_files(diff_map: dict[str, ChangedFile]) -> list[str]:
    return [f for f in diff_map if f.endswith(".py")]
