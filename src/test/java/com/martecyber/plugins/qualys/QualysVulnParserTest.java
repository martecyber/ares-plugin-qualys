package com.martecyber.plugins.qualys;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class QualysVulnParserTest {

    private static String detection(String qid, String status, int ignored) {
        return "<DETECTION><QID>" + qid + "</QID><SEVERITY>3</SEVERITY><PORT>443</PORT><PROTOCOL>tcp</PROTOCOL>"
            + "<STATUS>" + status + "</STATUS><IS_IGNORED>" + ignored + "</IS_IGNORED></DETECTION>";
    }

    @Test
    void fixedAndIgnoredDetectionsCarryTheirState() throws Exception {
        String page = "<R><HOST><ID>1</ID><IP>10.0.0.1</IP><DETECTION_LIST>"
            + detection("1", "Active", 0) + detection("2", "Active", 1) + detection("3", "Fixed", 1)
            + "</DETECTION_LIST></HOST></R>";

        var detections = new QualysVulnParser(new ObjectMapper()).parseDetections(List.of(page), Map.of()).getDetections();

        assertEquals("open", detections.get(0).getState());
        assertTrue(detections.get(1).isAccepted());
        assertTrue(detections.get(2).isFixed());
    }

    @Test
    void lastDetectionDateComesFromTheDetectionOrTheScanHeader() throws Exception {
        String page = "<R><HOST><ID>1</ID><IP>10.0.0.1</IP><DETECTION_LIST><DETECTION><QID>1</QID>"
            + "<LAST_FOUND_DATETIME>2026-01-31T10:00:00Z</LAST_FOUND_DATETIME></DETECTION></DETECTION_LIST></HOST></R>";
        var api = new QualysVulnParser(new ObjectMapper()).parseDetections(List.of(page), Map.of());
        assertEquals(java.time.OffsetDateTime.parse("2026-01-31T10:00:00Z"), api.getDetections().get(0).getLastSeen());

        String scan = "<SCAN><HEADER><KEY value=\"TITLE\">t</KEY><KEY value=\"DATE\">2026-09-02T15:31:10Z</KEY></HEADER>"
            + "<IP value=\"10.0.0.1\"><VULNS><CAT value=\"x\" port=\"443\"><VULN number=\"1\" severity=\"3\"><TITLE>T</TITLE>"
            + "</VULN></CAT></VULNS></IP></SCAN>";
        var file = new QualysScanResultsXmlParser().parse(scan.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(java.time.OffsetDateTime.parse("2026-09-02T15:31:10Z"), file.getDetections().get(0).getLastSeen());
        assertEquals("T", file.getDetections().get(0).getTitle());
    }

    @Test
    void rawDataKeepsEveryEntryOfNestedListsAndTheKnowledgeBaseEntry() throws Exception {
        String scan = "<SCAN><IP value=\"10.0.0.1\"><VULNS><CAT value=\"x\" port=\"443\"><VULN number=\"1\" severity=\"3\">"
            + "<TITLE>T</TITLE><CVE_ID_LIST><CVE_ID><ID>CVE-2020-0001</ID></CVE_ID><CVE_ID><ID>CVE-2020-0002</ID></CVE_ID></CVE_ID_LIST>"
            + "<RESULT><![CDATA[banner]]></RESULT></VULN></CAT></VULNS></IP></SCAN>";
        var finding = new ObjectMapper().readTree(new QualysScanResultsXmlParser()
            .parse(scan.getBytes(java.nio.charset.StandardCharsets.UTF_8)).getDetections().get(0).getRawData()).path("finding");
        assertEquals(2, finding.path("CVE_ID_LIST").path("CVE_ID").size());
        assertEquals("banner", finding.path("RESULT").asText());
        assertEquals("1", finding.path("number").asText());

        String page = "<R><HOST><ID>7</ID><IP>10.0.0.1</IP><DETECTION_LIST>" + detection("1", "Active", 0)
            + detection("2", "Active", 0) + "</DETECTION_LIST></HOST></R>";
        var kb = new QualysClient.KbEntry("T", null, null, null, List.of(), Map.of("SOLUTION", "patch"), "diag", "patch");
        var detections = new QualysVulnParser(new ObjectMapper()).parseDetections(List.of(page), Map.of("2", kb)).getDetections();
        var raw = new ObjectMapper().readTree(detections.get(1).getRawData());
        assertEquals("2", raw.path("detection").path("QID").asText());
        assertEquals("7", raw.path("host").path("ID").asText());
        assertTrue(raw.path("host").path("DETECTION_LIST").isMissingNode());
        assertEquals("patch", raw.path("knowledgeBase").path("SOLUTION").asText());
        assertEquals("diag\n\nSolution: patch", detections.get(1).getDescription());
    }
}
