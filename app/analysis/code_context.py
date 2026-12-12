"""LLM에 넘길 코드 컨텍스트 수집.

저장소 전체를 프롬프트에 넣으면 비용이 폭증한다. 스택트레이스에 찍힌 위치 주변과
의심 파일만 줄 번호와 함께 잘라서 넣는다.
"""
import re
from pathlib import Path

_FRAME = re.compile(r'File "([^"]+)", line (\d+)')


def _resolve(repo: Path, raw_path: str) -> Path | None:
    """컨테이너 경로(/app/app/api/routes/orders.py)를 저장소 상대 경로로 맞춘다."""
    raw = Path(raw_path)
    # 절대 경로의 루트("/")까지 joinpath에 넣으면 저장소 밖 파일(site-packages 등)을 가리키게 된다
    parts = raw.parts[1:] if raw.is_absolute() else raw.parts
    for i in range(len(parts)):
        candidate = repo.joinpath(*parts[i:]).resolve()
        # 경로는 스택트레이스와 LLM이 준 값이다. '../'로 저장소 밖 파일을 읽어 프롬프트에 넣지 않는다
        if candidate.is_relative_to(repo) and candidate.is_file():
            return candidate
    return None


def _window(path: Path, repo: Path, center: int | None, radius: int, full_max_lines: int) -> dict:
    """{path, start, end, text}. text 줄마다 '  12| ' 줄 번호가 붙는다."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if center is None or len(lines) <= full_max_lines:
        start, end = 1, len(lines)
    else:
        start, end = max(1, center - radius), min(len(lines), center + radius)
    body = "\n".join(f"{n:>4}| {lines[n - 1]}" for n in range(start, end + 1))
    return {"path": str(path.relative_to(repo)), "start": start, "end": end, "text": body}


def render(blocks: list[dict]) -> str:
    return "\n\n".join(f"### {b['path']} (lines {b['start']}-{b['end']})\n{b['text']}" for b in blocks)


def from_stacktrace(repo_root: str, stacktrace: str | None, radius: int = 25, max_files: int = 4) -> str:
    return render(stacktrace_blocks(repo_root, stacktrace, radius, max_files))


def stacktrace_blocks(repo_root: str, stacktrace: str | None, radius: int = 25, max_files: int = 4) -> list[dict]:
    if not stacktrace:
        return []
    repo = Path(repo_root).resolve()
    seen, blocks = set(), []
    # 가장 안쪽(마지막) 프레임이 원인에 가깝기 때문에 뒤에서부터 본다
    for raw, line in reversed(_FRAME.findall(stacktrace)):
        path = _resolve(repo, raw)
        if not path or path in seen:
            continue
        seen.add(path)
        blocks.append(_window(path, repo, int(line), radius, full_max_lines=120))
        if len(blocks) >= max_files:
            break
    return blocks


def from_files(repo_root: str, files: list[str], full_max_lines: int = 300) -> str:
    repo = Path(repo_root).resolve()
    blocks = []
    for f in files:
        path = _resolve(repo, f)
        if path:
            # 수정 대상 파일은 패치 컨텍스트가 정확해야 하므로 가능하면 전체를 준다
            blocks.append(_window(path, repo, None, 0, full_max_lines))
    return render(blocks)
