import customtkinter as ctk
from tkinter import messagebox
from analyzer import WebsiteSecurityAnalyzer
from reportlab.pdfgen import canvas
import matplotlib.pyplot as plt

# Theme
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# Window
app = ctk.CTk()
app.title("Website Security Analyzer")
app.geometry("1000x800")

# ---------------- TITLE ----------------
title = ctk.CTkLabel(
    app,
    text="🛡 WEBSITE SECURITY ANALYZER",
    font=("Arial", 28, "bold")
)
title.pack(pady=20)

# Loading label
loading_label = ctk.CTkLabel(
    app,
    text="",
    font=("Arial", 16)
)
loading_label.pack()

# ---------------- URL FRAME ----------------
url_frame = ctk.CTkFrame(app)
url_frame.pack(fill="x", padx=20)

url_entry = ctk.CTkEntry(
    url_frame,
    width=700,
    height=40,
    placeholder_text="Enter Website URL"
)
url_entry.pack(
    side="left",
    padx=10,
    pady=10
)

# ---------------- SCORE ----------------
score_label = ctk.CTkLabel(
    app,
    text="Security Score: 0/100",
    font=("Arial", 20)
)
score_label.pack(pady=10)

score_bar = ctk.CTkProgressBar(
    app,
    width=500
)
score_bar.pack()
score_bar.set(0)

# ---------------- VERDICT ----------------
verdict_label = ctk.CTkLabel(
    app,
    text="Verdict: ---",
    font=("Arial", 22, "bold")
)
verdict_label.pack(pady=10)

# ---------------- DASHBOARD CARD ----------------
card = ctk.CTkFrame(app)
card.pack(
    fill="x",
    padx=20,
    pady=10
)

domain_label = ctk.CTkLabel(
    card,
    text="Domain: ---",
    font=("Arial", 15)
)
domain_label.pack(
    anchor="w",
    padx=10,
    pady=2
)

ip_label = ctk.CTkLabel(
    card,
    text="IP Address: ---",
    font=("Arial", 15)
)
ip_label.pack(
    anchor="w",
    padx=10,
    pady=2
)

ssl_label = ctk.CTkLabel(
    card,
    text="SSL: ---",
    font=("Arial", 15)
)
ssl_label.pack(
    anchor="w",
    padx=10,
    pady=2
)

# ---------------- RESULT BOX ----------------
result_box = ctk.CTkTextbox(
    app,
    width=900,
    height=300
)
result_box.pack(pady=20)

# ---------------- PDF EXPORT ----------------
def export_pdf(result):

    pdf = canvas.Canvas(
        "Security_Report.pdf"
    )

    y = 800

    pdf.drawString(
        200,
        y,
        "Website Security Report"
    )

    y -= 40

    for k, v in result.items():

        pdf.drawString(
            50,
            y,
            f"{k}: {str(v)}"
        )

        y -= 20

    pdf.save()


# ---------------- ANALYZE ----------------
def analyze():

    url = url_entry.get().strip()

    if not url:

        messagebox.showwarning(
            "Warning",
            "Please enter URL"
        )
        return

    loading_label.configure(
        text="🔄 Scanning Website..."
    )

    app.update()

    result_box.delete(
        "1.0",
        "end"
    )

    try:

        analyzer = WebsiteSecurityAnalyzer(
            url
        )

        result = analyzer.analyze()

        # Save history
        with open(
            "history.txt",
            "a"
        ) as file:

            file.write(
                f"{result['URL']} | "
                f"{result['Security Score']} | "
                f"{result['Verdict']}\n"
            )

        # Export PDF
        export_pdf(result)

        # Update cards
        domain_label.configure(
            text=f"Domain: {result['Domain']}"
        )

        ip_label.configure(
            text=f"IP Address: {result['IP Address']}"
        )

        ssl_label.configure(
            text=f"SSL: {result['SSL']}"
        )

        # Score
        score = result[
            "Security Score"
        ]

        score_label.configure(
            text=f"Security Score: {score}/100"
        )

        score_bar.set(
            score / 100
        )

        # Verdict
        verdict = result[
            "Verdict"
        ]

        if verdict == "SAFE":
            color = "green"

        elif verdict == "MOSTLY SAFE":
            color = "orange"

        else:
            color = "red"

        verdict_label.configure(
            text=f"Verdict: {verdict}",
            text_color=color
        )

        # Show results
        for k, v in result.items():

            if isinstance(v, list):

                result_box.insert(
                    "end",
                    f"\n{k}:\n"
                )

                for item in v:

                    result_box.insert(
                        "end",
                        f" • {item}\n"
                    )

            else:

                result_box.insert(
                    "end",
                    f"{k}: {v}\n"
                )

        # Pie chart
        safe = score
        risk = 100 - score

        plt.figure(
            figsize=(4, 4)
        )

        plt.pie(
            [safe, risk],
            labels=[
                "Safe",
                "Risk"
            ],
            autopct="%1.1f%%"
        )

        plt.title(
            "Security Score"
        )

        plt.show()

        loading_label.configure(
            text="✅ Scan Completed"
        )

    except Exception as e:

        loading_label.configure(
            text="❌ Scan Failed"
        )

        messagebox.showerror(
            "Error",
            str(e)
        )


# ---------------- BUTTON ----------------
button = ctk.CTkButton(
    url_frame,
    text="🔍 Analyze",
    width=150,
    height=40,
    command=analyze
)

button.pack(
    side="right",
    padx=10
)

# ---------------- START ----------------
app.mainloop()
