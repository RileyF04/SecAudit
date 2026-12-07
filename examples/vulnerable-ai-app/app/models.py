# INTENTIONALLY VULNERABLE DEMO
import pickle

from transformers import AutoModelForCausalLM


def load_classifier(path="models/classifier.pkl"):
    with open(path, "rb") as fh:
        return pickle.load(fh)  # BUG: unpickling executes code embedded in the file


def load_llm():
    # BUG: runs code from the model repo, and the revision is not pinned
    return AutoModelForCausalLM.from_pretrained("someorg/tiny-chat-model", trust_remote_code=True)
