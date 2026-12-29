import os
from pypdf import PdfReader
import chromadb


def build_database():
    """Read every PDF in this folder and save its chunks in Chroma."""

    # Start with an empty database every time
    client = chromadb.PersistentClient(path="db")
    try:
        client.delete_collection("scam_docs")
    except Exception:
        pass
    collection = client.create_collection("scam_docs")

    # Go through every PDF in this folder
    for filename in os.listdir("."):
        if not filename.lower().endswith(".pdf"):
            continue

        # 1. Read the PDF
        reader = PdfReader(filename)
        text = ""
        for page in reader.pages:
            text += (page.extract_text() or "") + "\n"

        # 2. Cut the text into 800-character chunks.
        #    Each chunk repeats the last 200 characters of the one before,
        #    so a sentence on the edge is never cut off from its heading.
        size = 800
        overlap = 200
        chunks = [text[i:i+size] for i in range(0, len(text), size - overlap)]

        # 3. Save the chunks in Chroma
        collection.upsert(
            documents=chunks,
            ids=[f"{filename}-{n}" for n in range(len(chunks))],
            metadatas=[{"source": filename} for _ in chunks],
        )
        print(f"{filename}: saved {len(chunks)} chunks")

    return collection


# Run it when you type: python ingest.py
if __name__ == "__main__":
    build_database()
