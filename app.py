import streamlit as st
from verify import analyze

st.set_page_config(page_title="TrueNorth Verify", page_icon="🍁")

st.title("🍁 TrueNorth Verify")
st.write("Paste a suspicious email or message. We check it for common scam warning signs in Canada.")

# The Clear button empties both boxes and the uploaded file
if "upload_key" not in st.session_state:
    st.session_state["upload_key"] = 0


def clear_all():
    st.session_state["email"] = ""
    st.session_state["header"] = ""
    st.session_state["upload_key"] += 1   # a new key gives a fresh, empty upload box


# 1. Get the message: paste it, or upload a file
email = st.text_area("Email or message", height=250, key="email",
                     placeholder="Paste the full text of the email or message here...")
uploaded = st.file_uploader("...or upload a .txt or .eml file", type=["txt", "eml"],
                            key=f"upload_{st.session_state['upload_key']}")
if uploaded is not None:
    email = uploaded.read().decode("utf-8", errors="ignore")

# 2. Optional: the email header, to see where the email really came from
with st.expander("Add the email header (optional, but it finds much more)"):
    st.markdown("In Gmail on a computer: open the email, click **⋮** at the top right, "
                "choose **Show original**, then **Copy to clipboard**, and paste it here.")
    header = st.text_area("Email header", height=200, key="header",
                          placeholder="Delivered-To: ...\nReceived: ...\nFrom: ...")

# 3. Two buttons side by side: Check it and Clear
left, right, _ = st.columns([1, 1, 4])
check = left.button("Check it", type="primary")
right.button("Clear", on_click=clear_all)

if check:
    if not email.strip() and not header.strip():
        st.warning("Please paste a message or a header first.")
    else:
        with st.spinner("Checking... this can take up to a minute."):
            result = analyze(email, header)

        # 4. Show the verdict in color
        final = result["final"]
        if final == "RED":
            st.error("🔴 RED: This looks like a scam. Do not click links, reply, "
                     "or send money or personal information.")
        elif final == "YELLOW":
            st.warning("🟡 YELLOW: Some warning signs. Check with the company using "
                       "the phone number or website you find yourself, not the one in the message.")
        else:
            st.success("🟢 GREEN: No warning signs found. Still be careful with links "
                       "and requests for money.")

        # 5. Show the reasons
        st.subheader("Rule check")
        if result["found"]:
            for line in result["found"]:
                st.markdown(f"- {line}")
        else:
            st.write("No rule matched.")

        if result["header"]:
            st.subheader("Where the email came from")
            st.table({"Check": list(result["header"].keys()),
                      "Result": list(result["header"].values())})

        st.subheader("AI check")
        if result["ai_source"]:
            st.caption(f"Checked by {result['ai_source']}")
        st.write(result["ai_answer"])

        if final == "RED":
            st.info("You can report scams to the Canadian Anti-Fraud Centre: "
                    "1-888-495-8501 or antifraudcentre.ca")

st.caption("For the AI check, the message text is sent to OpenAI. The header is checked by rules only, "
           "and only the sender's domain name is looked up in the public domain registry. "
           "TrueNorth Verify does not save anything.")
