"""Synthetic Red-to-Blue handoffs with both browsers disconnected."""
import json
import os
import re
import unittest
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]
# id, allowed devices, evidence, assessment, remediation, verdict
CASES = [
    ("serre", [0, 2], [0, 3], 1, 2, 0),
    ("consignes", [0, 1], [1, 2], 0, 0, 1),
    ("froid", [1, 2], [1, 3], 2, 1, 2),
    ("lumiere", [0, 2], [0, 2], 1, 0, 0),
]


class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(executable_path=os.getenv("CHROME_BIN"))
        cls.bundle = ROOT / "dist/IoTBreaker-Pentest-Lab.html"
        assert cls.bundle.is_file(), "Exécuter python build.py avant ces tests"

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()

    def setUp(self):
        self.errors = []
        self.network = []
        self.pages = []

    def open(self, width=1440, source=False):
        p = self.browser.new_page(viewport={"width": width, "height": 940}, locale="fr-FR")
        self.pages.append(p)
        p.set_default_timeout(4500)
        p.context.set_offline(True)
        p.on("pageerror", lambda e: self.errors.append(str(e)))
        p.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        p.on("request", lambda r: self.network.append(r.url)
             if not r.url.startswith(("file:", "blob:", "data:")) else None)
        p.goto(((ROOT / "index.html") if source else self.bundle).as_uri())
        expect(p.locator(".card")).to_have_count(4)
        self.layout(p)
        return p

    def tearDown(self):
        for page in self.pages:
            page.close()
        self.assertEqual(self.network, [])
        self.assertEqual(self.errors, [])

    def layout(self, p):
        self.assertLessEqual(p.evaluate("document.body.scrollWidth"), p.viewport_size["width"])

    def choose(self, p, field, selected):
        for index in selected:
            p.locator(f'input[name="{field}"]').nth(index).check()

    def submit(self, p):
        p.locator("form button[type=submit]").click()
        self.layout(p)

    def save(self, p):
        with p.expect_download() as download:
            p.locator('[data-action="save"]').click()
        return dict(name=download.value.suggested_filename, mimeType="application/json",
                    buffer=download.value.path().read_bytes())

    def test_two_browsers_and_reports(self):
        red, blue = self.open(), self.open(393)
        for key, devices, pieces, claim, fix, verdict in CASES:
            red.locator(f'.card[data-mission="{key}"]').click()
            self.choose(red, "devices", devices)
            self.choose(red, "confirm", [0])
            self.submit(red)
            self.choose(red, "proof", pieces)
            self.choose(red, "claim", [claim])
            self.submit(red)
            expect(red.locator(".role")).to_have_text("Blue Team")
            data = self.save(red)
            self.assertEqual(len(json.loads(data["buffer"])["events"]), 2)
            blue.locator("#file").set_input_files(data)
            expect(blue.locator(".role")).to_have_text("Blue Team")
            self.layout(blue)
            blue.locator("summary").click()
            expect(blue.locator(".proof")).to_have_count(4)
            self.choose(blue, "fix", [fix])
            self.submit(blue)
            self.assertFalse(blue.locator("form").count())
            blue.locator('[data-sample="1"]').click()
            expect(blue.locator("form")).to_have_count(0)
            blue.locator('[data-sample="0"]').click()
            self.choose(blue, "verdict", [verdict])
            self.submit(blue)
            expect(blue.locator(".result strong")).to_have_text("100 / 100")
            expect(blue.locator(".finding")).to_have_count(5)
            expect(blue.locator(".result h2")).to_have_text([
                "Contrôle validé", "Écart persistant", "Preuves insuffisantes"
            ][verdict])
            document = blue.pdf(format="A4", print_background=True, prefer_css_page_size=True)
            self.assertTrue(document.startswith(b"%PDF-"))
            self.assertEqual(len(re.findall(rb"/Type\s*/Page\b", document)), 2, key)
            if os.environ.get("LAB_PDF_DIR"):
                (Path(os.environ["LAB_PDF_DIR"]) / (key+".pdf")).write_bytes(document)
            red.locator('[data-nav="home"]').first.click()
        blue.locator('[data-nav="reports"]').first.click()
        expect(blue.locator(".reportRow")).to_have_count(4)
        expect(blue.locator(".summary b")).to_have_text(["100 / 100", "2", "1", "1"])

    def test_mandate_and_scoring(self):
        p = self.open(320)
        p.locator(".card").first.click()
        self.choose(p, "devices", [0, 1])
        self.choose(p, "confirm", [0])
        self.submit(p)
        expect(p.locator(".warn")).to_contain_text("refusé")
        self.choose(p, "devices", [0, 2])
        self.choose(p, "confirm", [0])
        self.submit(p)
        self.choose(p, "proof", [0])
        self.choose(p, "claim", [0])
        self.submit(p)
        expect(p.locator("#err")).to_contain_text("deux pièces")
        self.choose(p, "proof", [1])
        self.submit(p)
        self.choose(p, "fix", [0])
        self.submit(p)
        p.locator("[data-sample]").first.click()
        p.locator("[data-sample]").first.click()
        self.choose(p, "verdict", [1])
        self.submit(p)
        expect(p.locator(".result strong")).to_have_text("35 / 100")
        document = p.pdf(format="A4", print_background=True, prefer_css_page_size=True)
        self.assertEqual(len(re.findall(rb"/Type\s*/Page\b", document)), 2)
        p.locator('[data-action="restart"]').click()
        p.locator('[data-action="clear"]').click()
        expect(p.locator("input:checked")).to_have_count(0)

    def test_bad_import_and_overwrite(self):
        p = self.open(1024)
        p.locator(".card").first.click()
        saved = self.save(p)
        self.choose(p, "devices", [0, 2])
        self.choose(p, "confirm", [0])
        self.submit(p)
        for payload in [b"{}", b"x"*8193, b"\xff", b'{"events":[],"score":999}']:
            p.locator("#file").set_input_files({**saved, "buffer":payload})
            expect(p.locator("#toast")).to_contain_text("refusé")
            expect(p.locator(".role")).to_have_text("Red Team")
        p.locator("#file").set_input_files(saved)
        expect(p.locator("dialog")).to_be_visible()
        p.keyboard.press("Escape")
        expect(p.locator(".role")).to_have_text("Red Team")
        p.locator("#file").set_input_files(saved)
        p.locator('[data-action="restore"]').click()
        expect(p.locator(".work h2")).to_have_text("Valider le mandat")

    def test_sources_filters_and_inventory(self):
        p = self.open(375, source=True)
        p.locator('[data-filter="done"]').click()
        expect(p.locator(".card")).to_have_count(0)
        p.locator('.empty button').click()
        p.locator('[data-nav="devices"]').click()
        expect(p.locator(".device")).to_have_count(12)
        expect(p.locator(".device .red")).to_have_count(4)
        self.layout(p)
        p.locator('#head [data-action="help"]').click()
        expect(p.locator("dialog")).to_be_visible()
        p.keyboard.press("Escape")
        p.locator('[data-nav="reports"]').click()
        expect(p.locator(".reportRow")).to_have_count(0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
