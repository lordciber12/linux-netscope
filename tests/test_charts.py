import unittest

from netscope import charts


class NiceMax(unittest.TestCase):
    def test_rounding(self):
        self.assertEqual(charts.nice_max(0), 1.0)
        self.assertEqual(charts.nice_max(None), 1.0)
        self.assertEqual(charts.nice_max(7), 10)
        self.assertEqual(charts.nice_max(1500), 2000)
        self.assertEqual(charts.nice_max(0.3), 0.5)
        self.assertEqual(charts.nice_max(100), 100)


class LineChart(unittest.TestCase):
    def test_points_inside_box_and_scaled(self):
        ch = charts.line_chart([10.0, 20.0, 40.0], 400, 200, pad=(40, 10, 10, 20))
        x0, y0, x1, y1 = ch.box
        self.assertEqual(ch.box, (40, 10, 390, 180))
        self.assertEqual(len(ch.segments), 1)
        pts = ch.segments[0]
        self.assertEqual(pts[0][0], x0)
        self.assertEqual(pts[-1][0], x1)
        for x, y in pts:
            self.assertTrue(x0 <= x <= x1 and y0 <= y <= y1)
        self.assertLess(pts[2][1], pts[1][1])          # higher latency = higher on screen (smaller y)
        self.assertEqual(ch.loss_markers, [])

    def test_loss_breaks_line_and_is_marked_on_axis(self):
        ch = charts.line_chart([10.0, None, 12.0, 13.0, None, None, 9.0], 400, 200)
        y1 = ch.box[3]
        self.assertEqual([len(s) for s in ch.segments], [2])
        self.assertEqual(len(ch.dots), 2)               # isolated good samples before/after the gaps
        self.assertEqual(len(ch.loss_markers), 3)
        self.assertTrue(all(y == y1 for _x, y in ch.loss_markers))
        xs = [x for x, _ in ch.loss_markers]
        self.assertEqual(xs, sorted(xs))

    def test_all_lost_and_empty_and_single(self):
        ch = charts.line_chart([None, None], 300, 150)
        self.assertEqual((ch.segments, ch.dots, len(ch.loss_markers)), ([], [], 2))
        self.assertEqual(charts.line_chart([], 300, 150).count, 0)
        one = charts.line_chart([5.0], 300, 150)
        self.assertEqual(len(one.dots), 1)
        self.assertEqual(len(charts.line_chart([None], 300, 150).loss_markers), 1)

    def test_clamped_to_ymax_and_tiny_canvas(self):
        ch = charts.line_chart([5.0, 500.0], 300, 150, ymax=10)
        self.assertEqual(ch.box[1], ch.segments[0][1][1])     # clipped at the top of the plot
        tiny = charts.line_chart([1.0, 2.0], 10, 10)
        x0, y0, x1, y1 = tiny.box
        self.assertTrue(x1 > x0 and y1 > y0)

    def test_ticks(self):
        ch = charts.line_chart([10.0], 300, 150)
        self.assertEqual(ch.ticks[0][1], 0)
        self.assertEqual(ch.ticks[-1][1], ch.ymax)
        self.assertEqual(ch.ticks[0][0], ch.box[3])


class BarChart(unittest.TestCase):
    ROWS = [("2026-05-01", 100, 50), ("2026-05-02", 0, 0), ("2026-05-03", 300, 100)]

    def test_rects_stack_and_scale(self):
        ch = charts.bar_chart(self.ROWS, 400, 200, pad=(40, 10, 10, 20))
        x0, y0, x1, y1 = ch.box
        self.assertEqual(len(ch.bars), 3)
        self.assertEqual(ch.ymax, 500)
        big = ch.bars[2]
        self.assertEqual(big.total, 400)
        self.assertAlmostEqual(big.rx[3], y1)                    # rx sits on the axis
        self.assertAlmostEqual(big.tx[3], big.rx[1])             # tx stacked directly above rx
        self.assertAlmostEqual(y1 - big.tx[1], (y1 - y0) * 400 / 500.0)
        zero = ch.bars[1]
        self.assertEqual(zero.rx[1], zero.rx[3])
        for b in ch.bars:
            self.assertTrue(x0 <= b.rx[0] < b.rx[2] <= x1)
        self.assertLess(ch.bars[0].rx[2], ch.bars[1].rx[0])     # bars do not overlap

    def test_empty_and_labels(self):
        self.assertEqual(charts.bar_chart([], 300, 150).bars, [])
        self.assertEqual(charts.short_label("2026-05-01 13"), "13h")
        self.assertEqual(charts.short_label("2026-05-01"), "05-01")
        self.assertEqual(charts.short_label("2026-05"), "2026-05")
        self.assertEqual(charts.thin_labels(3, 5), [0, 1, 2])
        idx = charts.thin_labels(24, 6)
        self.assertEqual(idx[-1], 23)
        self.assertLessEqual(len(idx), 6)
        self.assertEqual(charts.thin_labels(0, 5), [])


if __name__ == "__main__":
    unittest.main()
