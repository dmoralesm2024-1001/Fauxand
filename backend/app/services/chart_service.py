"""
Servicio de generación de gráficos para reportes de período.
Produce una imagen PNG con dashboard de 4 gráficos en tema claro profesional
(fondo blanco, compatible con la plantilla SONDA).
"""

import io
import math
from typing import Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import matplotlib.ticker as mticker
from matplotlib.gridspec import GridSpec

# ── Paleta clara SONDA ───────────────────────────────────────────────────────
BG_DARK   = "#FFFFFF"   # Fondo de figura: blanco
BG_PANEL  = "#F8F9FA"   # Fondo de ejes: gris muy claro
BG_PANEL2 = "#F0F2F5"   # Fondo de badge
BORDER    = "#D1D5DB"   # Bordes de ejes
TEXT_PRI  = "#111827"   # Texto principal: casi negro
TEXT_SEC  = "#6B7280"   # Texto secundario: gris medio
ACCENT    = "#2563EB"   # Azul SONDA

THREAT_COLORS = {
    "malware":   "#EF4444",
    "phishing":  "#F97316",
    "spam":      "#EAB308",
    "marketing": "#8B5CF6",
    "clean":     "#22C55E",
    "unknown":   "#6B7280",
}

THREAT_LABELS = {
    "malware":   "Malware",
    "phishing":  "Phishing",
    "spam":      "Spam",
    "marketing": "Marketing",
    "clean":     "Limpio",
    "unknown":   "Desconocido",
}

THREAT_ORDER = ["malware", "phishing", "spam", "marketing", "clean", "unknown"]


# ── Helpers ──────────────────────────────────────────────────────────────────

def _setup_ax(ax, title: str = ""):
    ax.set_facecolor(BG_PANEL)
    for spine in ax.spines.values():
        spine.set_color(BORDER)
        spine.set_linewidth(0.6)
    ax.tick_params(colors=TEXT_SEC, labelsize=7.5)
    ax.xaxis.label.set_color(TEXT_SEC)
    ax.yaxis.label.set_color(TEXT_SEC)
    if title:
        ax.set_title(
            title, color=TEXT_PRI, fontsize=8.5, fontweight="bold",
            pad=7, loc="left",
        )


def _risk_level(threat_dist: Dict[str, int], total: int):
    if total == 0:
        return "SIN DATOS", TEXT_SEC
    mal = threat_dist.get("malware", 0)
    phi = threat_dist.get("phishing", 0)
    spa = threat_dist.get("spam", 0)
    if mal > 0 or phi / max(total, 1) >= 0.30:
        return "CRÍTICO", "#EF4444"
    if phi > 0 or spa / max(total, 1) >= 0.40:
        return "ALTO",    "#F97316"
    if spa > 0:
        return "MEDIO",   "#EAB308"
    return "BAJO", "#22C55E"


# ── Gráfico 1: Dona — distribución de amenazas ───────────────────────────────

def _draw_donut(ax, threat_dist: Dict[str, int], total: int):
    _setup_ax(ax, "DISTRIBUCIÓN DE AMENAZAS")
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_xticks([])
    ax.set_yticks([])

    labels, sizes, colors = [], [], []
    for k in THREAT_ORDER:
        if threat_dist.get(k, 0) > 0:
            labels.append(THREAT_LABELS[k])
            sizes.append(threat_dist[k])
            colors.append(THREAT_COLORS[k])

    if not sizes:
        ax.text(0.5, 0.5, "Sin datos", ha="center", va="center",
                color=TEXT_SEC, fontsize=9, transform=ax.transAxes)
        return

    _, _, autotexts = ax.pie(
        sizes, labels=None, colors=colors,
        autopct=lambda p: f"{p:.1f}%" if p > 4 else "",
        startangle=90,
        wedgeprops=dict(width=0.52, edgecolor="#FFFFFF", linewidth=1.5),
        pctdistance=0.78,
    )
    for at in autotexts:
        at.set_fontsize(6.5)
        at.set_color(TEXT_PRI)
        at.set_fontweight("bold")

    # Totalizador central
    ax.text(0,  0.10, str(total),   ha="center", va="center",
            color=TEXT_PRI, fontsize=19, fontweight="bold")
    ax.text(0, -0.16, "correos\nanalizados", ha="center", va="center",
            color=TEXT_SEC, fontsize=6.5, linespacing=1.4)

    # Leyenda compacta
    patches = [
        mpatches.Patch(color=colors[i], label=f"{labels[i]}  ({sizes[i]})")
        for i in range(len(labels))
    ]
    ax.legend(
        handles=patches, loc="lower center", bbox_to_anchor=(0.5, -0.28),
        ncol=3, fontsize=6.5, frameon=False, labelcolor=TEXT_SEC,
        handlelength=0.9, handletextpad=0.4, columnspacing=0.7,
    )


# ── Gráfico 2: Barras apiladas — tendencia diaria ────────────────────────────

def _draw_trend(ax, daily_data: List[Dict]):
    _setup_ax(ax, "TENDENCIA DIARIA DE AMENAZAS")

    if not daily_data:
        ax.text(0.5, 0.5, "Sin datos para el período", ha="center", va="center",
                color=TEXT_SEC, fontsize=9, transform=ax.transAxes)
        return

    n = len(daily_data)
    dates = [d["date"] for d in daily_data]
    bottoms = [0.0] * n
    legend_handles = []

    for key in THREAT_ORDER:
        vals = [float(d.get(key, 0)) for d in daily_data]
        if sum(vals) == 0:
            continue
        ax.bar(
            range(n), vals, bottom=bottoms,
            color=THREAT_COLORS[key],
            edgecolor="#FFFFFF", linewidth=0.4, width=0.72,
        )
        bottoms = [b + v for b, v in zip(bottoms, vals)]
        legend_handles.append(
            mpatches.Patch(color=THREAT_COLORS[key], label=THREAT_LABELS[key])
        )

    # Eje X: mostrar máx ~10 etiquetas, formato MM-DD
    step = max(1, math.ceil(n / 10))
    ax.set_xticks(range(0, n, step))
    ax.set_xticklabels(
        [dates[i][5:] for i in range(0, n, step)],   # MM-DD
        rotation=35, ha="right", fontsize=7, color=TEXT_SEC,
    )
    ax.yaxis.set_major_locator(mticker.MaxNLocator(integer=True, nbins=5))
    ax.grid(axis="y", color=BORDER, linewidth=0.4, linestyle="--", alpha=0.5)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    if legend_handles:
        ax.legend(
            handles=legend_handles, fontsize=6.5, frameon=False,
            labelcolor=TEXT_SEC, loc="upper right", ncol=3,
            handlelength=0.8, handletextpad=0.4, columnspacing=0.6,
        )


# ── Gráfico 3: Barras horizontales — top subtipos ────────────────────────────

def _draw_subtypes(ax, subtype_dist: Dict[str, int]):
    _setup_ax(ax, "TOP SUBTIPOS DE AMENAZA")

    if not subtype_dist:
        ax.text(0.5, 0.5, "Sin datos", ha="center", va="center",
                color=TEXT_SEC, fontsize=9, transform=ax.transAxes)
        return

    items = sorted(subtype_dist.items(), key=lambda x: x[1])[-8:]
    labels = [k[:34] + "…" if len(k) > 34 else k for k, _ in items]
    values = [v for _, v in items]
    n = len(values)

    # Gradiente rojo-amarillo-verde (más alto = más crítico)
    bar_colors = [plt.cm.RdYlGn_r(0.15 + 0.65 * (i / max(n - 1, 1))) for i in range(n)]

    bars = ax.barh(range(n), values, color=bar_colors,
                   edgecolor="#FFFFFF", linewidth=0.4, height=0.62)

    for bar, v in zip(bars, values):
        ax.text(
            bar.get_width() + max(values) * 0.02,
            bar.get_y() + bar.get_height() / 2,
            str(v), va="center", fontsize=7, color=TEXT_PRI, fontweight="bold",
        )

    ax.set_yticks(range(n))
    ax.set_yticklabels(labels, fontsize=7, color=TEXT_SEC)
    ax.xaxis.set_major_locator(mticker.MaxNLocator(integer=True, nbins=4))
    ax.grid(axis="x", color=BORDER, linewidth=0.4, linestyle="--", alpha=0.5)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_xlim(0, max(values) * 1.18)


# ── Gráfico 4: Score promedio por tipo ───────────────────────────────────────

def _draw_scores(ax, score_avg: Dict[str, float]):
    _setup_ax(ax, "SCORE PROMEDIO POR TIPO")

    labels, values, colors = [], [], []
    for k in THREAT_ORDER:
        if k in score_avg:
            labels.append(THREAT_LABELS[k])
            values.append(round(score_avg[k], 1))
            colors.append(THREAT_COLORS[k])

    if not values:
        ax.text(0.5, 0.5, "Sin datos", ha="center", va="center",
                color=TEXT_SEC, fontsize=9, transform=ax.transAxes)
        return

    bars = ax.barh(range(len(labels)), values, color=colors,
                   edgecolor="#FFFFFF", linewidth=0.4, height=0.52)

    for bar, v in zip(bars, values):
        ax.text(
            bar.get_width() + 0.8,
            bar.get_y() + bar.get_height() / 2,
            f"{v:.1f}", va="center", fontsize=7.5, color=TEXT_PRI, fontweight="bold",
        )

    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels, fontsize=7.5, color=TEXT_SEC)
    ax.set_xlim(0, 108)

    # Líneas de umbral
    for xval, label, color in [
        (60, "SPAM",     "#EAB308"),
        (70, "PHISHING", "#F97316"),
        (80, "MALWARE",  "#EF4444"),
    ]:
        ax.axvline(xval, color=color, linewidth=0.7, linestyle="--", alpha=0.65)
        ax.text(xval + 0.4, len(labels) - 0.45, label,
                fontsize=5.0, color=color, alpha=0.8, va="top")

    ax.grid(axis="x", color=BORDER, linewidth=0.4, linestyle="--", alpha=0.5)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


# ── Función principal ────────────────────────────────────────────────────────

def generate_charts_png(
    threat_dist: Dict[str, int],
    subtype_dist: Dict[str, int],
    daily_data: List[Dict],
    score_avg: Dict[str, float],
    total: int,
    date_from: str,
    date_to: str,
) -> bytes:
    """
    Genera el dashboard de 3 gráficos como PNG (fondo blanco).
    Layout: Dona + Tendencia diaria (fila superior) | Subtipos ancho completo (fila inferior).
    Retorna los bytes PNG listos para embeber en el DOCX.
    """
    plt.rcParams.update({
        "font.family":       "DejaVu Sans",
        "font.size":         8,
        "text.color":        TEXT_PRI,
        "axes.labelcolor":   TEXT_SEC,
        "xtick.color":       TEXT_SEC,
        "ytick.color":       TEXT_SEC,
        "figure.facecolor":  BG_DARK,
        "savefig.facecolor": BG_DARK,
        "axes.edgecolor":    BORDER,
        "axes.facecolor":    BG_PANEL,
    })

    fig = plt.figure(figsize=(12.0, 8.5), dpi=180)
    fig.patch.set_facecolor(BG_DARK)

    # ── Header ──────────────────────────────────────────────────────────────
    fig.text(
        0.03, 0.975,
        "ANÁLISIS DE SEGURIDAD  ·  RESUMEN DEL PERÍODO",
        color=TEXT_PRI, fontsize=10.5, fontweight="bold", va="top",
    )
    fig.text(
        0.03, 0.948,
        f"Período: {date_from}  →  {date_to}   ·   Total analizado: {total} correo(s)",
        color=TEXT_SEC, fontsize=7.8, va="top",
    )

    # Nivel de riesgo (badge esquina derecha)
    level, risk_color = _risk_level(threat_dist, total)
    fig.text(
        0.97, 0.971,
        f"NIVEL DE RIESGO  ·  {level}",
        color=risk_color, fontsize=8.5, fontweight="bold", va="top", ha="right",
        bbox=dict(
            boxstyle="round,pad=0.45", facecolor=BG_PANEL2,
            edgecolor=risk_color, linewidth=1.2,
        ),
    )

    # Línea separadora
    fig.add_artist(plt.Line2D(
        [0.03, 0.97], [0.925, 0.925],
        transform=fig.transFigure, color=BORDER, linewidth=0.8,
    ))

    # ── Layout 4 paneles (2×2): Dona | Tendencia / Subtipos | Score avg ──
    gs = GridSpec(
        2, 2, figure=fig,
        left=0.05, right=0.97,
        top=0.90, bottom=0.10,
        wspace=0.36, hspace=0.55,
    )

    _draw_donut(   fig.add_subplot(gs[0, 0]), threat_dist, total)
    _draw_trend(   fig.add_subplot(gs[0, 1]), daily_data)
    _draw_subtypes(fig.add_subplot(gs[1, 0]), subtype_dist)
    _draw_scores(  fig.add_subplot(gs[1, 1]), score_avg)

    # ── Footer ───────────────────────────────────────────────────────────────
    fig.text(
        0.97, 0.012,
        "Fauxand  ·  SONDA Cybersecurity",
        color=TEXT_SEC, fontsize=6.2, ha="right", va="bottom", style="italic",
    )

    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=180,
                facecolor="#FFFFFF", edgecolor="none")
    plt.close(fig)
    buf.seek(0)
    return buf.read()
