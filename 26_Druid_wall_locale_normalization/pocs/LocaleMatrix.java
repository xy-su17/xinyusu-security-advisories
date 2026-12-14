import com.alibaba.druid.wall.WallProvider;
import com.alibaba.druid.wall.spi.MySqlWallProvider;
import java.util.Locale;

public class LocaleMatrix {
    static void run(String ver) {
        Locale.setDefault(Locale.ROOT);
        WallProvider p1 = new MySqlWallProvider();
        boolean rootUpper = p1.checkDenyFunction("LOAD_FILE"); // false => blocked
        boolean rootSchema = p1.checkDenySchema("INFORMATION_SCHEMA");
        Locale.setDefault(new Locale("tr", "TR"));
        WallProvider p2 = new MySqlWallProvider();
        boolean trUpper = p2.checkDenyFunction("LOAD_FILE");    // true => bypass
        boolean trSchema = p2.checkDenySchema("INFORMATION_SCHEMA");
        System.out.printf("%-9s ROOT:LOAD_FILE=%s INFO_SCHEMA=%s | tr-TR:LOAD_FILE=%s INFO_SCHEMA=%s | lower=%s%n",
            ver, rootUpper ? "ALLOW" : "BLOCK", rootSchema ? "ALLOW" : "BLOCK",
            trUpper ? "ALLOW" : "BLOCK", trSchema ? "ALLOW" : "BLOCK",
            "LOAD_FILE".toLowerCase());
    }
    public static void main(String[] a) {
        String[] jars = {"druid-1.2.20.jar","druid-1.2.24.jar","druid-1.2.26.jar","druid-1.2.28.jar"};
        for (String j : jars) {
            System.out.println("--- " + j + " ---");
            // run in separate JVM per jar handled by shell; here reflect current classpath
            run(j);
        }
    }
}
