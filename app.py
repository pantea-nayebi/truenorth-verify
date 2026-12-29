import streamlit as st
from verify import analyze

st.set_page_config(page_title="TrueNorth Verify", page_icon="🍁")

st.title("🍁 TrueNorth Verify")
st.write("Paste a suspicious email or message. We check it for common scam warning signs in Canada.")

# 1. Get the message: paste it, or upload a file
email = st.text_area("Email or message", height=250,
                     placeholder="Paste the full text of the email or message here...")
uploaded = st.file_uploader("...or upload a .txt or .eml file", type=["txt", "eml"])
if uploaded is not None:
    email = uploaded.read().decode("utf-8", errors="ignore")

# 2. Check it when the button is pressed
if st.button("Check it", type="primary"):
    if not email.strip():
        st.warning("Please paste a message or upload a file first.")
    else:
        with st.spinner("Checking... this can take up to a minute."):
            result = analyze(email)

        # 3. Show the verdict in color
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

        # 4. Show the reasons
        st.subheader("Rule check")
        if result["found"]:
            for line in result["found"]:
                st.markdown(f"- {line}")
        else:
            st.write("No rule matched.")

        st.subheader("AI check")
        if result["ai_source"]:
            st.caption(f"Checked by {result['ai_source']}")
        st.write(result["ai_answer"])

        if final == "RED":
            st.info("You can report scams to the Canadian Anti-Fraud Centre: "
                    "1-888-495-8501 or antifraudcentre.ca")

st.caption("For the AI check, the message is sent to OpenAI. TrueNorth Verify does not save it.")
