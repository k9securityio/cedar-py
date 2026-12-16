import random
import subprocess
import sys
import sysconfig
import unittest


class ImportModuleTestCase(unittest.TestCase):
    def test_cedarpy_module_imports(self):

        # noinspection PyUnresolvedReferences
        import cedarpy
        # successfully imported cedarpy module
        self.assertTrue(True)

    @unittest.skipUnless(sysconfig.get_config_var("Py_GIL_DISABLED"), "needs a free-threaded build")
    def test_import_keeps_the_gil_disabled(self):
        # An extension module that does not declare support for free threading
        # turns the GIL back on for the whole process (#110). Use a child
        # process, because another import in this one could have done that.
        result = subprocess.run(
            [sys.executable, "-c", "import sys, cedarpy; print(sys._is_gil_enabled())"],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual("False", result.stdout.strip(), result.stderr)


class InvokeModuleTestFunctionTestCase(unittest.TestCase):

    def test_invoke_echo(self):
        import cedarpy
        expect = f'This is a test message: {random.randint(0, 10000)}'
        actual = cedarpy.echo(expect)
        self.assertEqual(expect, actual)
