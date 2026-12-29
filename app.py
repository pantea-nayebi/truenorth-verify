import base64
import os
import streamlit as st
from verify import analyze

HERE = os.path.dirname(os.path.abspath(__file__))
st.set_page_config(page_title="TrueNorth Verify", page_icon=os.path.join(HERE, "maple.png"))

# CSMIC header: same logo, colours and links as the CSMIC portal
CSMIC_LOGO = (
    "https://img1.wsimg.com/isteam/ip/293f6104-798b-43eb-82b3-48ae2ad365ce/"
    "csmic-logo-transparent.png/:/rs=w:112,h:112,cg:true,m/cr=w:112,h:112/qt=q:95"
)
st.markdown(
    f"""
<style>
.block-container {{padding-top: 1.2rem;}}
.csmic-bar {{display: flex; align-items: center; justify-content: space-between;
    flex-wrap: wrap; gap: 10px; padding: 8px 0 14px; border-bottom: 1px solid #e3e9f1;}}
.csmic-brand {{display: flex; align-items: center; gap: 10px; text-decoration: none !important;}}
.csmic-brand img {{width: 48px; height: 48px;}}
.csmic-brand span {{font-weight: 800; font-size: 24px; color: #0b1f33;}}
.csmic-nav {{display: flex; align-items: center; flex-wrap: wrap; gap: 18px;}}
.csmic-nav a {{color: #0070b8 !important; text-decoration: none !important;
    font-size: 13px; font-weight: 600; letter-spacing: 0.06em;}}
.csmic-nav a.csmic-btn {{background: #0070b8; color: #ffffff !important;
    padding: 9px 16px; border-radius: 6px;}}
.csmic-back {{margin: 10px 0 0; font-size: 14px;}}
.csmic-back a {{color: #0070b8 !important; text-decoration: none !important;}}
</style>
<div class="csmic-bar">
  <a class="csmic-brand" href="https://csmic.ca/" target="_top">
    <img src="{CSMIC_LOGO}" alt="CSMIC logo"><span>CSMIC</span>
  </a>
  <div class="csmic-nav">
    <a href="https://csmic.ca/security-tools" target="_top">SECURITY TOOLS</a>
    <a href="https://csmic.ca/" target="_top">CSMIC.CA</a>
    <a class="csmic-btn" href="https://csmic.ca/contact" target="_top">CONTACT US</a>
  </div>
</div>
<div class="csmic-back"><a href="https://csmic.ca/security-tools" target="_top">&larr; Back to Security Tools</a></div>
""",
    unsafe_allow_html=True,
)

# Red maple leaf in Canada's official red (FIP red, RGB 235, 45, 55)
LEAF_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 96">'
    '<polygon fill="#EB2D37" points="50,0 56,14 64,10 61,34 71,22 75,31 94,24 '
    '87,40 97,45 76,59 81,68 55,63 52.5,64 52.5,92 47.5,92 47.5,64 45,63 19,68 '
    '24,59 3,45 13,40 6,24 25,31 29,22 39,34 36,10 44,14"/></svg>'
)
LEAF_B64 = base64.b64encode(LEAF_SVG.encode()).decode()
st.markdown(
    f'<h1><img src="data:image/svg+xml;base64,{LEAF_B64}" '
    f'style="height:0.9em; vertical-align:-0.08em; margin-right:0.3em">'
    f'TrueNorth Verify</h1>',
    unsafe_allow_html=True,
)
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

# The person decides whether the message text may go to OpenAI
use_ai = st.checkbox("Also get an AI explanation (sends the message text to OpenAI)", value=True)

# 3. Two buttons side by side: Check it and Clear
left, right, _ = st.columns([1, 1, 4])
check = left.button("Check it", type="primary")
right.button("Clear", on_click=clear_all)

if check:
    if not email.strip() and not header.strip():
        st.warning("Please paste a message or a header first.")
    else:
        with st.spinner("Checking... this can take up to a minute."):
            result = analyze(email, header, use_ai)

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

st.caption("TrueNorth Verify is a helper, not a guarantee. A green result does not prove a message is safe. "
           "When in doubt, contact the company using a phone number or website you find yourself.")
with st.expander("Privacy: how your data is handled"):
    st.markdown(
        "- **What we use:** only what you paste or upload, for this one check.\n"
        "- **What we keep:** nothing. TrueNorth Verify stores no copy and no log of your message.\n"
        "- **Who else sees it:** if the AI explanation is on, the message text (up to 6,000 characters) "
        "is sent to OpenAI. OpenAI does not use API data to train its models, and may keep it for up to "
        "30 days for abuse monitoring. Turn the AI off above to keep your message out of it.\n"
        "- **The header** is checked by rules only and is never sent to OpenAI. Only the sender's domain "
        "name is looked up in the public domain registry (RDAP).\n"
        "- **Tip:** remove your own name, account numbers and SIN before you paste.\n"
        "- We built this to follow the principles of Canada's private-sector privacy law (PIPEDA): "
        "consent, limited collection and openness. Questions: [CSMIC](https://csmic.ca)."
    )
