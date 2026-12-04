using System.Collections.ObjectModel;

namespace Charon.Desktop.ViewModels;

/// <summary>A row whose content can be updated in place, so selection and scroll position survive.</summary>
public interface IRow<out TKey, in TSource>
{
    TKey Key { get; }

    void Update(TSource source);
}

/// <summary>
/// Brings a bound collection in line with fresh data while touching as few
/// rows as possible: lists redraw less, and selected rows stay selected.
/// </summary>
public static class RowSync
{
    /// <summary>For rows with identity: existing rows are moved and updated, not replaced.</summary>
    public static void ByKey<TRow, TKey, TSource>(
        ObservableCollection<TRow> rows,
        IReadOnlyList<TSource> source,
        Func<TSource, TKey> keyOf,
        Func<TSource, TRow> create)
        where TRow : IRow<TKey, TSource>
        where TKey : notnull
    {
        var wanted = source.Select(keyOf).ToHashSet();
        for (var i = rows.Count - 1; i >= 0; i--)
        {
            if (!wanted.Contains(rows[i].Key))
                rows.RemoveAt(i);
        }
        var comparer = EqualityComparer<TKey>.Default;
        for (var i = 0; i < source.Count; i++)
        {
            var key = keyOf(source[i]);
            var found = -1;
            for (var j = i; j < rows.Count; j++)
            {
                if (comparer.Equals(rows[j].Key, key))
                {
                    found = j;
                    break;
                }
            }
            if (found < 0)
            {
                rows.Insert(i, create(source[i]));
                continue;
            }
            if (found != i)
                rows.Move(found, i);
            rows[i].Update(source[i]);
        }
    }

    /// <summary>For plain values: replaces only the positions whose value changed.</summary>
    public static void ByPosition<T>(ObservableCollection<T> rows, IReadOnlyList<T> source)
    {
        var comparer = EqualityComparer<T>.Default;
        for (var i = 0; i < source.Count; i++)
        {
            if (i == rows.Count)
                rows.Add(source[i]);
            else if (!comparer.Equals(rows[i], source[i]))
                rows[i] = source[i];
        }
        while (rows.Count > source.Count)
            rows.RemoveAt(rows.Count - 1);
    }
}
