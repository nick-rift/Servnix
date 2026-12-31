#!/usr/bin/env python3
"""Servnix-Markenzeichen erzeugen (SVG). Ausgabe: <repo>/public/brand/.

Bildmarke "Sentinel Trace": ein S als Leiterbahn mit zwei Anschlusspunkten
(offener Eingang oben, gefuellter Endpunkt unten). Wortmarke: "servnix" in
Inter Display SemiBold (SIL OFL 1.1), als Pfade - keine Schrift noetig.
"""
import os, sys
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "public", "brand")
os.makedirs(OUT, exist_ok=True)

NAVY = '#0B1220'; NAVY2 = '#111C31'; CYAN = '#22D3EE'; CYAN_DEEP = '#0E7490'; INK = '#E6EDF7'; INK_DARK = '#0B1220'

# ---------------------------------------------------------------- Bildmarke (64er Raster)
TRACE = 'M44 16H27a9 9 0 0 0 0 18h10a9 9 0 0 1 0 18H22'
def glyph(color, hole_fill):
    # Leiterbahn + offener Eingangs-Pad (Ring) oben rechts + gefuellter End-Pad unten links
    return (f'<path d="{TRACE}" fill="none" stroke="{color}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>'
            f'<circle cx="48.5" cy="16" r="5" fill="{hole_fill}" stroke="{color}" stroke-width="3.6"/>'
            f'<circle cx="17" cy="52" r="5.6" fill="{color}"/>')

# ---------------------------------------------------------------- Wortmarke als Pfade
font = TTFont('/usr/share/fonts/opentype/inter/InterDisplay-SemiBold.otf')
gs = font.getGlyphSet(); cmap = font.getBestCmap(); upm = font['head'].unitsPerEm
hmtx = font['hmtx']
def word_paths(text, size, tracking=-0.01):
    """-> (svg path d, width, cap/x metrics) bei Schriftgroesse size, Grundlinie y=0."""
    scale = size / upm; x = 0.0; d = []
    for ch in text:
        gname = cmap[ord(ch)]
        pen = SVGPathPen(gs, ntos=lambda v: f'{v:.1f}'.rstrip('0').rstrip('.'))
        # y nach unten (SVG): spiegeln
        tp = TransformPen(pen, (scale, 0, 0, -scale, x, 0))
        gs[gname].draw(tp)
        d.append(pen.getCommands())
        x += hmtx[gname][0] * scale + tracking * size
    return ' '.join(d), x - tracking * size

xh = font['OS/2'].sxHeight / upm
WORD = 'servnix'

def write(name, body, w, h, title):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:g} {h:g}" role="img" aria-label="{title}"><title>{title}</title>{body}</svg>\n'
    open(os.path.join(OUT, name), 'w').write(svg)

# Bildmarke: dunkel / hell / mono
write('servnix-mark.svg', glyph(CYAN, NAVY), 64, 64, 'Servnix')
write('servnix-mark-light.svg', glyph(CYAN_DEEP, '#FFFFFF'), 64, 64, 'Servnix')
write('servnix-mark-mono.svg', glyph('#000000', 'none'), 64, 64, 'Servnix')
write('servnix-mark-mono-white.svg', glyph('#FFFFFF', 'none'), 64, 64, 'Servnix')

# Wortmarke (Hoehe 64): Grundlinie bei 46
size = 44; base = 46
d, ww = word_paths(WORD, size)
def word(color): return f'<path transform="translate(0 {base})" fill="{color}" d="{d}"/>'
write('servnix-wordmark.svg', word(INK), round(ww + 1, 1), 64, 'Servnix')
write('servnix-wordmark-light.svg', word(INK_DARK), round(ww + 1, 1), 64, 'Servnix')
write('servnix-wordmark-mono.svg', word('#000000'), round(ww + 1, 1), 64, 'Servnix')

# Kombiniertes Logo (horizontal): Marke 64 + Abstand 14 + Wortmarke
gap = 14
def logo(gc, hole, wc):
    return f'{glyph(gc, hole)}<g transform="translate({64 + gap} 0)">{word(wc)}</g>'
LW = round(64 + gap + ww + 2, 1)
write('servnix-logo.svg', logo(CYAN, NAVY, INK), LW, 64, 'Servnix')
write('servnix-logo-light.svg', logo(CYAN_DEEP, '#FFFFFF', INK_DARK), LW, 64, 'Servnix')
write('servnix-logo-mono.svg', logo('#000000', 'none', '#000000'), LW, 64, 'Servnix')
write('servnix-logo-mono-white.svg', logo('#FFFFFF', 'none', '#FFFFFF'), LW, 64, 'Servnix')

# App-Icon / Favicon: Kachel mit Navy-Verlauf, Marke zentriert
def tile(size_px, radius, inset):
    s = (size_px - 2 * inset) / 64
    return (f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{NAVY2}"/><stop offset="1" stop-color="{NAVY}"/></linearGradient></defs>'
            f'<rect width="{size_px}" height="{size_px}" rx="{radius}" fill="url(#g)"/>'
            f'<rect x="1.5" y="1.5" width="{size_px - 3}" height="{size_px - 3}" rx="{radius - 1.5}" fill="none" stroke="{CYAN}" stroke-opacity=".22" stroke-width="3"/>'
            f'<g transform="translate({inset} {inset}) scale({s:g})">{glyph(CYAN, NAVY)}</g>')
write('servnix-app-icon.svg', tile(512, 112, 88), 512, 512, 'Servnix')
# Favicon: kleinere Innenabstaende, damit die Marke bei 16-32 px lesbar bleibt
# Favicon: kraeftigere Linie und gefuellte Anschluesse, damit die Marke bei 16-32 px lesbar bleibt
fav = (f'<path d="{TRACE}" fill="none" stroke="{CYAN}" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>'
       f'<circle cx="48.5" cy="16" r="6.4" fill="{CYAN}"/><circle cx="17" cy="52" r="6.4" fill="{CYAN}"/>')
write('favicon.svg', f'<rect width="64" height="64" rx="14" fill="{NAVY}"/><g transform="translate(3 3) scale(.906)">{fav}</g>', 64, 64, 'Servnix')

# Open-Graph-Grafik 1200x630
og_d, og_w = word_paths(WORD, 120)
sub_d, sub_w = word_paths('Self-hosted Linux server security', 34, 0)
og = (f'<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{NAVY2}"/><stop offset="1" stop-color="#070B14"/></linearGradient>'
      f'<pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" stroke="{CYAN}" stroke-opacity=".06"/></pattern></defs>'
      f'<rect width="1200" height="630" fill="url(#bg)"/><rect width="1200" height="630" fill="url(#grid)"/>'
      f'<g transform="translate(120 175) scale(2.6)">{glyph(CYAN, NAVY2)}</g>'
      f'<path transform="translate(330 300)" fill="{INK}" d="{og_d}"/>'
      f'<path transform="translate(334 368)" fill="#9FB0C8" d="{sub_d}"/>'
      f'<rect x="120" y="470" width="960" height="2" fill="{CYAN}" fill-opacity=".25"/>')
tag_d, _ = word_paths('Sentinel rules  ·  optional AI Copilot  ·  manual approval  ·  backup & rollback', 24, 0)
og += f'<path transform="translate(120 528)" fill="#9FB0C8" d="{tag_d}"/>'
write('og-image.svg', og, 1200, 630, 'Servnix - self-hosted Linux server security')
print('ok', LW, round(ww, 1))
