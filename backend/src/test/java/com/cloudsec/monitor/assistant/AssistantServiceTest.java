package com.cloudsec.monitor.assistant;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class AssistantServiceTest {

    @Autowired MockMvc mockMvc;

    @Test
    @WithMockUser(roles = {"USER"})
    void status_returns_fallback_mode() throws Exception {
        mockMvc.perform(get("/api/assistant/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("FALLBACK"))
                .andExpect(jsonPath("$.providerConfigured").value(false));
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void ask_summary_and_unknown_return_grounded_answers() throws Exception {
        mockMvc.perform(post("/api/assistant/ask")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"question\":\"Give me a summary\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("FALLBACK"))
                .andExpect(jsonPath("$.answer").value(org.hamcrest.Matchers.containsString("Platform summary")));

        mockMvc.perform(post("/api/assistant/ask")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"question\":\"What is the weather on Mars?\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.answer").value(org.hamcrest.Matchers.containsString("I don't have data on that")));
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void ask_over_500_chars_returns_400() throws Exception {
        String tooLong = "a".repeat(501);
        mockMvc.perform(post("/api/assistant/ask")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"question\":\"" + tooLong + "\"}")
                        .with(csrf()))
                .andExpect(status().isBadRequest());
    }
}
