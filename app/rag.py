import hashlib
import os
from pathlib import Path
import chromadb
import httpx


def embed(texts):
    # One text per request: batched /api/embed calls crash the embedding runner
    # on the Windows (Vulkan) Ollama backend, while single requests are stable.
    url = os.environ.get('OLLAMA_URL', 'http://host.docker.internal:11434') + '/api/embed'
    model = os.getenv('EMBED_MODEL', 'nomic-embed-text')
    vectors = []
    for text in texts:
        r = httpx.post(url, json={'model': model, 'input': [text]}, timeout=180)
        r.raise_for_status()
        returned = r.json()['embeddings']
        if len(returned) != 1 or not returned[0]:
            raise ValueError('Embedding provider returned incomplete vectors')
        vectors.append(returned[0])
    return vectors


def collection():
    client = chromadb.HttpClient(host=os.getenv('CHROMA_HOST', 'chroma'), port=8000)
    model_hash = hashlib.sha256(os.getenv('EMBED_MODEL', 'nomic-embed-text').encode()).hexdigest()[:12]
    return client.get_or_create_collection('playbooks-' + model_hash, embedding_function=None)


def ingest():
    docs, ids, metadata = [], [], []
    for path in sorted(Path('playbooks').glob('*.md')):
        for i, text in enumerate(path.read_text(encoding='utf-8').split('\n## ')):
            docs.append(text)
            ids.append(f'{path.stem}:{i}')
            metadata.append({'source': path.name, 'chunk': i})
    if not docs:
        raise ValueError('No playbooks found')
    c = collection()
    c.upsert(ids=ids, documents=docs, metadatas=metadata, embeddings=embed(docs))
    stale = list(set(c.get(include=[])['ids']) - set(ids))
    if stale:
        c.delete(ids=stale)
    return {'chunks': len(docs)}


def retrieve(query):
    c = collection()
    count = c.count()
    if count == 0:
        raise RuntimeError('Playbooks are not indexed; run bootstrap first')
    result = c.query(query_embeddings=embed([query]), n_results=min(3, count),
                     include=['documents', 'metadatas'])
    return [{'id': i, 'text': d, 'source': m['source']} for i, d, m in
            zip(result['ids'][0], result['documents'][0], result['metadatas'][0])]
