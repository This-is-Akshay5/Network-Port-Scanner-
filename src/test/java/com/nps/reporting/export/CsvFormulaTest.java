package com.nps.reporting.export;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Spreadsheet formula neutralisation, including trimmed leading characters. */
class CsvFormulaTest {

    @Test
    void directFormulasArePrefixedWithAnApostrophe() {
        assertEquals("\'=SUM(A1)", CsvExporter.escape("=SUM(A1)"));
        assertEquals("\'+1+1", CsvExporter.escape("+1+1"));
        assertEquals("\'-2+3", CsvExporter.escape("-2+3"));
        assertEquals("\'@cmd", CsvExporter.escape("@cmd"));
    }

    @Test
    void leadingWhitespaceAndControlCharactersDoNotHideAFormula() {
        assertEquals("\' =SUM(A1)", CsvExporter.escape(" =SUM(A1)"));
        assertEquals("\'   =1+1", CsvExporter.escape("   =1+1"));
        assertTrue(CsvExporter.escape("\t=1+1").startsWith("\'"));
        assertTrue(CsvExporter.escape("\r=1+1").contains("\'"));
        assertTrue(CsvExporter.escape("\n@cmd").contains("\'"));
        assertTrue(CsvExporter.escape("\u000B=1+1").startsWith("\'"));
    }

    @Test
    void negativeNumbersAndPlainTextStayUnchanged() {
        assertEquals("-5", CsvExporter.escape("-5"));
        assertEquals("-5.25", CsvExporter.escape("-5.25"));
        assertEquals("-5.2e3", CsvExporter.escape("-5.2e3"));
        assertEquals("1.5e-3", CsvExporter.escape("1.5e-3"));
        assertEquals("plain text", CsvExporter.escape("plain text"));
        assertEquals("\u00e9\u4e2d\u6587", CsvExporter.escape("\u00e9\u4e2d\u6587"));
    }

    @Test
    void quotedFieldsRemainValidCsv() {
        assertEquals("\"a,b\"", CsvExporter.escape("a,b"));
        assertEquals("\"say \"\"hi\"\"\"", CsvExporter.escape("say \"hi\""));
        assertEquals("\"a\nb\"", CsvExporter.escape("a\nb"));
        assertTrue(CsvExporter.escape(" =1+1,ok").startsWith("\"\'"));
    }
}
