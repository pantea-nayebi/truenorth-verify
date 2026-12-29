import chromadb
import ollama

# 1. Open the database
client = chromadb.PersistentClient(path="db")
collection = client.get_collection("scam_docs")

# 2. Get the question
question = input("Your question: ")

# 3. Find the 3 closest chunks
results = collection.query(query_texts=[question], n_results=3)
context = "\n\n".join(results["documents"][0])

# 4. Send the question and the chunks to Llama
prompt = f"""Answer the question using ONLY the text below.
Start your answer with one word: Yes, No, or "I don't know".
Then explain in one or two sentences, using the text.
Read carefully: if the text says someone will NOT or will NEVER do something,
then the answer to "Will they do it?" is No.
If the answer is not in the text, say "I don't know."

Text:
{context}

Question: {question}"""

response = ollama.chat(
    model="llama3.2",
    messages=[{"role": "user", "content": prompt}],
)
print(response["message"]["content"])