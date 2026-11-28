package com.cloudsec.monitor.reports;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class DashboardAndReportTest {

    @Autowired MockMvc mockMvc;

    @Test
    void csvExporter_neutralizes_formula_injection() {
        assertThat(CsvExporter.escapeCell("=CMD|'/C calc'!A0")).isEqualTo("'=CMD|'/C calc'!A0");
        assertThat(CsvExporter.escapeCell("+1+1")).isEqualTo("'+1+1");
        assertThat(CsvExporter.escapeCell("-2+3")).isEqualTo("'-2+3");
        assertThat(CsvExporter.escapeCell("@SUM(A1:A2)")).isEqualTo("'@SUM(A1:A2)");
        assertThat(CsvExporter.escapeCell("normal, text")).isEqualTo("\"normal, text\"");
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void dashboard_summary_and_csv_export_succeed() throws Exception {
        mockMvc.perform(get("/api/dashboard/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.provenance").value("SAMPLE"))
                .andExpect(jsonPath("$.totalLogs").exists());

        mockMvc.perform(get("/api/reports/findings.csv"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.containsString("text/csv")));
    }
}
