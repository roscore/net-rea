import unittest
from net_rea.infer import mapping, checks, sequence


class ModelsTest(unittest.TestCase):
    def test_linear(self):
        xs = [1, 9, 5, 7, 3]
        model = mapping(xs, [(11-x)//2 for x in xs])
        self.assertEqual(model.kind, "linear")
        self.assertEqual(model.predict(5), 3)
        with self.assertRaises(ValueError):
            model.predict(6)

    def test_outlier(self):
        self.assertIsNone(mapping([1, 4, 2, 3, 6, 5], [2, 8, 4, 6, 12, 12]))

    def test_lookup_requires_repeat_for_every_fold(self):
        xs, ys = [0, 2, 1, 0, 2, 1], [40, 5, 1, 40, 5, 1]
        self.assertEqual(mapping(xs, ys).kind, "lookup")
        self.assertIsNone(mapping(xs[:-1], ys[:-1]))
        self.assertIsNone(mapping(xs, ys[:-1]+[9]))

    def test_identical_and_insufficient(self):
        for xs in ([1]*20, [1, 2]*10, [1, 3, 2, 4]):
            self.assertIsNone(mapping(xs, xs))

    def test_counter_confounds(self):
        self.assertTrue(sequence([254,255,0,1]))
        self.assertFalse(sequence([0,1,4,3]))
        for ys in ([254,255,0,1,2], [1,2,3,4,5], [2,4,6,8,10], [1,4,8,12,13]):
            self.assertIsNone(mapping(ys,ys))

    def test_equal_hypotheses(self):
        xs = [1, 4, 5, 2, 3]*2
        self.assertEqual(mapping(xs, xs).kind, "agreement")

    def test_check_vectors(self):
        candidates = {name: fn(b"123456789").hex() for name, fn in checks().items()}
        self.assertEqual(candidates["CRC-8/SMBUS"], "f4")
        self.assertEqual(candidates["CRC-16/ARC LE"], "3dbb")
        self.assertEqual(candidates["CRC-16/IBM-3740 BE"], "29b1")
        self.assertEqual(candidates["SUM8"], "dd")
        self.assertEqual(candidates["XOR8"], "31")
