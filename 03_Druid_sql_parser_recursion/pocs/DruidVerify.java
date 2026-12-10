import com.alibaba.druid.DbType;
import com.alibaba.druid.sql.SQLUtils;
import com.alibaba.druid.wall.WallProvider;
import com.alibaba.druid.wall.spi.MySqlWallProvider;

public class DruidVerify {
    static String nested(int n) { return "SELECT " + "(".repeat(n) + "1" + ")".repeat(n); }
    public static void main(String[] args) {
        String mode = args.length > 0 ? args[0] : "wall";
        int depth = args.length > 1 ? Integer.parseInt(args[1]) : 600;
        String sql = nested(depth);
        long t0 = System.nanoTime();
        String result;
        try {
            switch (mode) {
                case "wall": {
                    WallProvider p = new MySqlWallProvider();
                    p.check(sql);
                    break;
                }
                case "single": SQLUtils.parseSingleStatement(sql, DbType.mysql); break;
                case "statements": SQLUtils.parseStatements(sql, DbType.mysql); break;
                default: throw new IllegalArgumentException("mode: wall|single|statements");
            }
            result = "OK";
        } catch (Throwable e) {
            result = e.getClass().getName();
        }
        long ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("mode=%s depth=%d payloadBytes=%d result=%s timeMs=%d%n", mode, depth, sql.length(), result, ms);
    }
}
