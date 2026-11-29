using System.Globalization;

namespace Sentinel.Agent.Core.Nex;

public static class NexScheduleEvaluator
{
    public static bool IsAllowedNow(NexAppRule rule, DateTimeOffset nowLocal)
    {
        if (rule.Blocked || !rule.Allowed)
            return false;

        if (!rule.ScheduleEnabled)
            return true;

        var dayIndex = (int)nowLocal.DayOfWeek; // Sunday=0..Saturday=6
        if (rule.ScheduleDays.Count > 0 && !rule.ScheduleDays.Contains(dayIndex))
            return false;

        if (!TimeSpan.TryParseExact(rule.ScheduleStartHHmm, @"hh\:mm", CultureInfo.InvariantCulture, out var start) &&
            !TimeSpan.TryParseExact(rule.ScheduleStartHHmm, @"h\:mm", CultureInfo.InvariantCulture, out start))
        {
            return true;
        }

        if (!TimeSpan.TryParseExact(rule.ScheduleEndHHmm, @"hh\:mm", CultureInfo.InvariantCulture, out var end) &&
            !TimeSpan.TryParseExact(rule.ScheduleEndHHmm, @"h\:mm", CultureInfo.InvariantCulture, out end))
        {
            return true;
        }

        var current = nowLocal.TimeOfDay;
        if (start <= end)
        {
            return current >= start && current <= end;
        }

        // Overnight window (e.g. 22:00 - 06:00)
        return current >= start || current <= end;
    }
}
