package com.cloudsec.monitor.logs;

import com.cloudsec.monitor.audit.AuditLog;
import com.cloudsec.monitor.audit.AuditRepository;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class LogControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LogUploadRepository logUploadRepository;

    @Autowired
    private CloudLogRepository cloudLogRepository;

    @Autowired
    private AuditRepository auditRepository;

    @Nested
    class UploadTests {

        @Test
        void upload_unauthenticated_returns401() throws Exception {
            MockMultipartFile file = new MockMultipartFile("file", "logs.json", "application/json",
                    "{\"Records\":[{\"eventTime\":\"2026-11-28T12:00:00Z\",\"eventName\":\"ConsoleLogin\"}]}".getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        @WithMockUser(username = "user", roles = {"USER"})
        void upload_userRole_returns403() throws Exception {
            MockMultipartFile file = new MockMultipartFile("file", "logs.json", "application/json",
                    "{\"Records\":[{\"eventTime\":\"2026-11-28T12:00:00Z\",\"eventName\":\"ConsoleLogin\"}]}".getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isForbidden());
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_emptyFile_returns400() throws Exception {
            MockMultipartFile file = new MockMultipartFile("file", "empty.json", "application/json", new byte[0]);

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isBadRequest());
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_wrongExtension_returns400() throws Exception {
            MockMultipartFile file = new MockMultipartFile("file", "logs.txt", "text/plain",
                    "some text".getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isBadRequest());
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_malformedJson_returns400() throws Exception {
            MockMultipartFile file = new MockMultipartFile("file", "bad.json", "application/json",
                    "{malformed json content".getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isBadRequest());
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_oversize_returns413() throws Exception {
            byte[] largeBytes = new byte[5 * 1024 * 1024 + 1024];
            MockMultipartFile file = new MockMultipartFile("file", "oversize.json", "application/json", largeBytes);

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isPayloadTooLarge());
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_rowErrorBudgetExceeded_returns422() throws Exception {
            String content = "{\"Records\":[" +
                    "{\"eventTime\":\"2026-11-28T12:00:00Z\",\"eventName\":\"ConsoleLogin\"}," +
                    "{\"invalidRecord\":\"noEventTime\"}," +
                    "{\"invalidRecord2\":\"noEventTime\"}" +
                    "]}";
            MockMultipartFile file = new MockMultipartFile("file", "bad_budget.json", "application/json",
                    content.getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isUnprocessableEntity());
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_successfulCloudTrail_savesLogUploadAndAudit() throws Exception {
            String content = "{\"Records\":[" +
                    "{\"eventTime\":\"2026-11-28T12:00:00Z\",\"eventName\":\"ConsoleLogin\",\"userIdentity\":{\"userName\":\"alice\"}}," +
                    "{\"eventTime\":\"2026-11-28T12:05:00Z\",\"eventName\":\"DescribeInstances\",\"userIdentity\":{\"userName\":\"bob\"}}" +
                    "]}";
            MockMultipartFile file = new MockMultipartFile("file", "valid_cloudtrail.json", "application/json",
                    content.getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.uploadId").isNumber())
                    .andExpect(jsonPath("$.accepted").value(2))
                    .andExpect(jsonPath("$.rejected").value(0))
                    .andExpect(jsonPath("$.duplicates").value(0))
                    .andExpect(jsonPath("$.provenance").value("SAMPLE"));

            List<LogUpload> uploads = logUploadRepository.findAll();
            assertThat(uploads).isNotEmpty();
            LogUpload lastUpload = uploads.get(uploads.size() - 1);
            assertThat(lastUpload.getFilename()).isEqualTo("valid_cloudtrail.json");
            assertThat(lastUpload.getSourceType()).isEqualTo("CLOUDTRAIL");
            assertThat(lastUpload.getUploadedBy()).isEqualTo("admin");

            List<AuditLog> auditLogs = auditRepository.findAll();
            assertThat(auditLogs).anyMatch(a -> "LOG_UPLOAD".equals(a.getAction()) && "admin".equals(a.getActor()));
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_successfulVpcFlow_savesLogUpload() throws Exception {
            String csvContent = "version,account_id,interface_id,srcaddr,dstaddr,srcport,dstport,protocol,packets,bytes,start,end,action,log_status\n" +
                    "2,123456789012,eni-12345,192.168.1.5,10.0.0.1,443,12345,6,10,1024,1764331200,1764331260,ACCEPT,OK\n";
            MockMultipartFile file = new MockMultipartFile("file", "vpc_flow.csv", "text/csv",
                    csvContent.getBytes(StandardCharsets.UTF_8));

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file)
                            .param("sourceType", "VPC_FLOW")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accepted").value(1))
                    .andExpect(jsonPath("$.rejected").value(0))
                    .andExpect(jsonPath("$.duplicates").value(0));
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void upload_getUploads_returnsList() throws Exception {
            mockMvc.perform(get("/api/logs/uploads"))
                    .andExpect(status().isOk())
                    .andExpect(content().contentTypeCompatibleWith("application/json"));
        }
    }

    @Nested
    class QueryTests {

        private byte[] readSampleFile(String filename) throws Exception {
            Path p = Path.of("..", "sample-data", filename);
            if (!Files.exists(p)) {
                p = Path.of("sample-data", filename);
            }
            return Files.readAllBytes(p);
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void uploadCloudTrailNormal_yields168Logs_andDeduplicatesOnReupload() throws Exception {
            byte[] normalBytes = readSampleFile("cloudtrail_normal.json");
            MockMultipartFile file1 = new MockMultipartFile("file", "cloudtrail_normal.json", "application/json", normalBytes);

            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file1)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accepted").value(168))
                    .andExpect(jsonPath("$.rejected").value(0))
                    .andExpect(jsonPath("$.duplicates").value(0));

            mockMvc.perform(get("/api/logs").param("size", "20"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(168))
                    .andExpect(jsonPath("$.content", hasSize(20)));

            MockMultipartFile file2 = new MockMultipartFile("file", "cloudtrail_normal.json", "application/json", normalBytes);
            mockMvc.perform(multipart("/api/logs/upload")
                            .file(file2)
                            .param("sourceType", "CLOUDTRAIL")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accepted").value(0))
                    .andExpect(jsonPath("$.duplicates").value(168));
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void filters_singleAndCombined_andWildcardEscape_andSqliSafe() throws Exception {
            byte[] normalBytes = readSampleFile("cloudtrail_normal.json");
            MockMultipartFile ctFile = new MockMultipartFile("file", "cloudtrail_normal.json", "application/json", normalBytes);
            mockMvc.perform(multipart("/api/logs/upload").file(ctFile).param("sourceType", "CLOUDTRAIL").with(csrf()))
                    .andExpect(status().isOk());

            byte[] vpcBytes = readSampleFile("vpc_flow_mixed.csv");
            MockMultipartFile vpcFile = new MockMultipartFile("file", "vpc_flow_mixed.csv", "text/csv", vpcBytes);
            mockMvc.perform(multipart("/api/logs/upload").file(vpcFile).param("sourceType", "VPC_FLOW").with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accepted").value(350));

            mockMvc.perform(get("/api/logs").param("sourceType", "VPC_FLOW"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(350));

            mockMvc.perform(get("/api/logs").param("category", "AUTHENTICATION"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(5));

            mockMvc.perform(get("/api/logs").param("actor", "alice").param("outcome", "DENIED"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(1));

            mockMvc.perform(get("/api/logs").param("sourceIp", "203.0.113.99"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(40));

            mockMvc.perform(get("/api/logs")
                            .param("from", "2026-03-10T12:29:00Z")
                            .param("to", "2026-03-10T12:35:00Z")
                            .param("sourceType", "VPC_FLOW"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements", greaterThanOrEqualTo(40)));

            mockMvc.perform(get("/api/logs").param("q", "%"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(0));

            mockMvc.perform(get("/api/logs").param("q", "' OR '1'='1'; DROP TABLE cloud_logs; --"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(0));

            mockMvc.perform(get("/api/logs").param("actor", "alice' OR '1'='1"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(0));

            Long anyId = cloudLogRepository.findAll().get(0).getId();
            mockMvc.perform(get("/api/logs/" + anyId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(anyId))
                    .andExpect(jsonPath("$.rawJson").isNotEmpty());

            mockMvc.perform(get("/api/logs/99999999"))
                    .andExpect(status().isNotFound());
        }
    }
}
