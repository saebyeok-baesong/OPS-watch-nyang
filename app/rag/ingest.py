"""증분 임베딩(Incremental Ingestion).

inf_document 테이블의 (doc_id, chunk_hash) 행이 매니페스트 역할을 한다. 다음 수집 때 이 행들과 비교한다.

- 청크 해시와 메타데이터가 같으면: 아무것도 하지 않는다(임베딩 0회)
- 본문 일부가 바뀌면: 새로 생긴 청크만 임베딩하고, 사라진 청크 행만 지운다
- 메타데이터만 바뀌면: 임베딩 없이 메타데이터 칼럼만 갱신한다
- 임베딩 모델이 바뀌면: 다른 모델로 만든 행은 없는 것으로 보고 다시 임베딩한다
"""
import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from psycopg_pool import ConnectionPool
from pydantic import AwareDatetime, BaseModel
from redis import Redis

from app.rag.chunker import chunk_text
from app.rag.embedder import CachedEmbedder

# migrations/infra_incident/versions/0001_initial.py의 documents.embedding(0002에서 inf_document로 이름 변경) vector(384)
EMBEDDING_DIM = 384


@dataclass
class Document:
    doc_id: str
    text: str
    service: str = "common"
    category: str = "general"
    doc_type: str = "runbook"
    updated_at: datetime | None = None
    source_uri: str | None = None

    def metadata(self) -> dict:
        ts = self.updated_at or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        # 1단계 매니페스트처럼 초 단위로 비교한다
        return {"service": self.service, "category": self.category, "doc_type": self.doc_type,
                "updated_at": ts.replace(microsecond=0)}


@dataclass
class IngestReport:
    skipped_docs: int = 0
    changed_docs: int = 0
    embedded_chunks: int = 0
    reused_chunks: int = 0
    deleted_chunks: int = 0
    details: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def to_pgvector(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.7g}" for x in vec) + "]"


class Chunk(BaseModel):
    hash: str
    content: str
    embedding: list[float]


class DocumentChange(BaseModel):
    """문서 하나에서 바뀐 것. 남는 청크는 메타데이터만 맞춘다."""

    doc_id: str
    service: str
    category: str
    doc_type: str
    updated_at: AwareDatetime
    embed_model: str
    delete: list[str]
    add: list[Chunk]


def apply_change(pool: ConnectionPool, change: DocumentChange) -> None:
    """통합 API 가 부른다. 다시 불러도, worker 둘이 같은 문서를 보내도 결과가 같다."""
    doc = change.model_dump(exclude={"delete", "add"})
    with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("DELETE FROM inf_document WHERE doc_id = %s AND chunk_hash = ANY(%s)", (change.doc_id, change.delete))
        cur.execute("""UPDATE inf_document SET doc_service = %(service)s, doc_category = %(category)s, doc_type = %(doc_type)s,
                         updated_at = %(updated_at)s WHERE doc_id = %(doc_id)s""", doc)
        cur.executemany(
            """INSERT INTO inf_document (doc_id, chunk_hash, content, doc_service, doc_category, doc_type, updated_at, embed_model,
                                       embedding)
               VALUES (%(doc_id)s, %(hash)s, %(content)s, %(service)s, %(category)s, %(doc_type)s, %(updated_at)s, %(embed_model)s,
                       %(vector)s::vector)
               ON CONFLICT (doc_id, chunk_hash) DO NOTHING""",
            [{**doc, "hash": c.hash, "content": c.content, "vector": to_pgvector(c.embedding)} for c in change.add])


class IncrementalIngestor:
    def __init__(self, db: ConnectionPool, embedder: CachedEmbedder, redis: Redis, save: Callable[[DocumentChange], None]):
        if embedder.dim != EMBEDDING_DIM:
            raise ValueError(f"임베딩 차원 {embedder.dim}이 inf_document.embedding({EMBEDDING_DIM})과 다르다. 마이그레이션이 필요하다")
        self.db = db
        self.embedder = embedder
        self.redis = redis
        self.save = save

    def ingest(self, docs: list[Document]) -> IngestReport:
        report = IngestReport()
        model = self.embedder.model_id
        with self.db.connection() as conn:
            for doc in docs:
                meta = doc.metadata()
                chunk_map = {_sha(c): c for c in chunk_text(doc.text)}  # 같은 문서 안 중복 청크 제거
                rows = conn.execute(
                    """SELECT chunk_hash, doc_service AS service, doc_category AS category, doc_type, updated_at, embed_model
                       FROM inf_document WHERE doc_id = %s""",
                    (doc.doc_id,),
                ).fetchall()
                current = {r["chunk_hash"] for r in rows if r["embed_model"] == model}
                same_meta = all({k: r[k] for k in meta} == meta for r in rows)
                if current == set(chunk_map) and len(rows) == len(current) and same_meta:
                    report.skipped_docs += 1
                    continue

                report.changed_docs += 1
                to_embed = [h for h in chunk_map if h not in current]
                to_keep = [h for h in chunk_map if h in current]
                to_delete = {r["chunk_hash"] for r in rows} - set(to_keep)

                vectors = self.embedder.embed([chunk_map[h] for h in to_embed]) if to_embed else []
                self.save(DocumentChange(
                    doc_id=doc.doc_id, **meta, embed_model=model, delete=sorted(to_delete),
                    add=[Chunk(hash=h, content=chunk_map[h], embedding=v) for h, v in zip(to_embed, vectors)]))
                # 이 모델로 다시 만든 청크는 삭제 수에서 뺀다(행은 지웠다가 새로 넣었다)
                deleted = len(to_delete - set(to_embed))
                report.embedded_chunks += len(to_embed)
                report.reused_chunks += len(to_keep)
                report.deleted_chunks += deleted
                report.details.append({"doc_id": doc.doc_id, "embedded": len(to_embed), "reused": len(to_keep), "deleted": deleted})

        if report.changed_docs:
            # 지식베이스가 바뀌면 검색 캐시 버전을 올려 이전 검색 결과 캐시를 무효화한다
            self.redis.incr("rag:version")
        return report
