package app.downloadcheck;

import android.content.Context;

import java.text.DateFormat;
import java.util.Date;

final class ReportText {
    static String summary(Context context, VirusTotal.Report report) {
        if (report.hasDetections()) {
            return context.getString(report.highRisk() ? R.string.many_hits : R.string.few_hits,
                    report.malicious + report.suspicious, report.evaluated);
        }
        switch (report.verdict) {
            case "excluded": return context.getString(R.string.skipped);
            case "unknown": return context.getString(R.string.unknown);
            case "in_progress": return context.getString(R.string.pending);
            case "no_results": return context.getString(R.string.empty_report);
            case "error": return context.getString(R.string.failed);
            default: return context.getString(R.string.clean, report.evaluated);
        }
    }

    static String details(Context context, VirusTotal.Report report) {
        StringBuilder text = new StringBuilder();
        if (report.hasDetections()) {
            text.append(context.getString(R.string.counts, report.malicious, report.suspicious));
            if (!report.engines.isEmpty()) {
                text.append('\n').append(report.engines);
            }
        }
        if ("report".equals(report.verdict) || report.analyzedAt > 0) {
            if (text.length() > 0) {
                text.append('\n');
            }
            String date = report.analyzedAt > 0 ? DateFormat.getDateTimeInstance(DateFormat.MEDIUM,
                    DateFormat.SHORT, context.getResources().getConfiguration().getLocales().get(0))
                    .format(new Date(report.analyzedAt)) : context.getString(R.string.no_date);
            text.append(context.getString(R.string.report_date, date));
        }
        return text.toString();
    }
}
