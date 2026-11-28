package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;

@Component
public class Anom002OffHoursRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "ANOM-002";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int startHour = ctx.intParam("businessStartHour", 7);
        int endHour = ctx.intParam("businessEndHour", 20);
        int minBaseline = ctx.intParam("minBaselineEvents", 20);
        double minRatio = ctx.doubleParam("minInHoursRatio", 0.9);

        Map<String, List<CloudLog>> byActor = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if ("VPC_FLOW".equalsIgnoreCase(log.getSourceType())) continue;
            String actor = log.getActor();
            if (actor == null || actor.isBlank()) continue;
            byActor.computeIfAbsent(actor, k -> new ArrayList<>()).add(log);
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : byActor.entrySet()) {
            String actor = entry.getKey();
            List<CloudLog> actorLogs = entry.getValue();
            if (actorLogs.size() < minBaseline) continue;

            int inHours = 0;
            List<CloudLog> offHours = new ArrayList<>();
            for (CloudLog c : actorLogs) {
                int hour = c.getEventTime().atZone(ZoneOffset.UTC).getHour();
                if (hour >= startHour && hour < endHour) {
                    inHours++;
                } else {
                    offHours.add(c);
                }
            }

            double ratio = (double) inHours / actorLogs.size();
            if (ratio < minRatio || offHours.isEmpty()) continue;

            // Group off-hours events by UTC day
            Map<LocalDate, List<CloudLog>> byDay = new LinkedHashMap<>();
            for (CloudLog c : offHours) {
                LocalDate day = c.getEventTime().atZone(ZoneOffset.UTC).toLocalDate();
                byDay.computeIfAbsent(day, k -> new ArrayList<>()).add(c);
            }

            for (Map.Entry<LocalDate, List<CloudLog>> dayEntry : byDay.entrySet()) {
                List<CloudLog> dayEvents = dayEntry.getValue();
                Provenance prov = dayEvents.get(0).getProvenance() != null
                        ? dayEvents.get(0).getProvenance() : Provenance.SAMPLE;
                String explanation = String.format(
                        "ANOM-002 fired: %d off-hours events for actor:%s on %s (baseline %.0f%% in-hours %02d:00-%02d:00 UTC).",
                        dayEvents.size(), actor, dayEntry.getKey(), ratio * 100.0, startHour, endHour);

                drafts.add(new FindingDraft(
                        ruleId(),
                        ctx.getCategory(),
                        "Off-hours activity for " + actor,
                        ctx.getBaseSeverity(),
                        "PRINCIPAL",
                        "actor:" + actor,
                        null,
                        dayEvents.get(0).getEventTime(),
                        dayEvents.get(dayEvents.size() - 1).getEventTime(),
                        dayEvents.size() + " off-hours events",
                        String.format("Baseline >= %.0f%% in %02d:00-%02d:00 UTC", minRatio * 100, startHour, endHour),
                        explanation,
                        "Verify whether the off-hours activity was authorized.",
                        prov,
                        WindowUtils.sampleIds(dayEvents, 20),
                        null
                ));
            }
        }
        return drafts;
    }
}
