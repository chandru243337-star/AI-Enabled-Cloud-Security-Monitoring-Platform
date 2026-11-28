package com.cloudsec.monitor.response;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class ResponseActionTest {

    @Autowired MockMvc mockMvc;
    @Autowired ResponseActionRepository repository;

    @BeforeEach
    void setUp() {
        repository.deleteAll();
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void propose_approve_blocklist_and_revert_lifecycle() throws Exception {
        // Invalid IP -> 400
        mockMvc.perform(post("/api/response-actions")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"actionType\":\"BLOCK_IP_SIM\",\"targetValue\":\"not-an-ip\",\"reason\":\"Brute force from attacker\"}")
                        .with(csrf()))
                .andExpect(status().isBadRequest());

        // Valid propose
        mockMvc.perform(post("/api/response-actions")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"actionType\":\"BLOCK_IP_SIM\",\"targetValue\":\"203.0.113.50\",\"reason\":\"Brute force from attacker\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PROPOSED"))
                .andExpect(jsonPath("$.simulation").value(true));

        Long id = repository.findAll().get(0).getId();

        // Approve without confirmSimulation=true -> 400
        mockMvc.perform(post("/api/response-actions/" + id + "/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmSimulation\":false,\"note\":\"Approved\"}")
                        .with(csrf()))
                .andExpect(status().isBadRequest());

        // Approve with confirmSimulation=true -> EXECUTED_SIM
        mockMvc.perform(post("/api/response-actions/" + id + "/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmSimulation\":true,\"note\":\"Approved simulation\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("EXECUTED_SIM"));

        // Blocklist has 1 entry
        mockMvc.perform(get("/api/response-actions/blocklist"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)));

        // Revert -> REVERTED, blocklist empty
        mockMvc.perform(post("/api/response-actions/" + id + "/revert")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"note\":\"False alarm\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REVERTED"));

        mockMvc.perform(get("/api/response-actions/blocklist"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    @WithMockUser(username = "user", roles = {"USER"})
    void user_cannot_approve_gets_403() throws Exception {
        mockMvc.perform(post("/api/response-actions/1/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmSimulation\":true,\"note\":\"Trying\"}")
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }
}
