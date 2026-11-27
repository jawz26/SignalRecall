package com.example.signalarchivereader.backup;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import com.example.signalarchivereader.backup.BackupFrame.SqlParameter;

/** A2 proposal: no SQL execution. Rows remain unauthenticated until caller verifies END/EOF. */
public final class StrictLegacySqlProjection {
    static final int MAX_SPECS=16, MAX_COLUMNS=512, MAX_SQL=64*1024, MAX_STATEMENTS=200_000;
    public static final class SchemaSpec {
        final String tableName, exactCreateSql, alternateCreateSql;
        final List<String> orderedColumns, alternateColumns;
        public SchemaSpec(String tableName,String exactCreateSql,List<String> orderedColumns) {
            this(tableName, exactCreateSql, orderedColumns, null, null);
        }
        public SchemaSpec(String tableName,String exactCreateSql,List<String> orderedColumns,
                String alternateCreateSql,List<String> alternateColumns) {
            this.tableName=tableName; this.exactCreateSql=exactCreateSql;
            this.orderedColumns=orderedColumns==null?null:Collections.unmodifiableList(new ArrayList<>(orderedColumns));
            this.alternateCreateSql=alternateCreateSql;
            this.alternateColumns=alternateColumns==null?null:Collections.unmodifiableList(new ArrayList<>(alternateColumns));
        }
        List<String> columnsForExactSql(String sql) {
            if (exactCreateSql.equals(sql)) return orderedColumns;
            if (alternateCreateSql != null && alternateCreateSql.equals(sql)) return alternateColumns;
            return null;
        }
    }
    public static final class RichSchemaSpec {
        final String tableName;
        final List<String> projectedColumns;
        final Map<String,String> requiredTypes;
        final String optionalColumn;

        public RichSchemaSpec(String tableName,List<String> projectedColumns,
                Map<String,String> requiredTypes) {
            this(tableName,projectedColumns,requiredTypes,null);
        }

        public RichSchemaSpec(String tableName,List<String> projectedColumns,
                Map<String,String> requiredTypes,String optionalColumn) {
            this.tableName=tableName;
            this.projectedColumns=projectedColumns==null?null:
                    Collections.unmodifiableList(new ArrayList<>(projectedColumns));
            this.requiredTypes=requiredTypes==null?null:
                    Collections.unmodifiableMap(new LinkedHashMap<>(requiredTypes));
            this.optionalColumn=optionalColumn;
        }
    }

    private static final class RichState {
        final int declaredColumns;
        final int[] selectedIndexes;

        RichState(int declaredColumns,int[] selectedIndexes) {
            this.declaredColumns=declaredColumns;
            this.selectedIndexes=selectedIndexes;
        }
    }

    private static final class DeclaredColumn {
        final String name;
        final String type;

        DeclaredColumn(String name,String type) {
            this.name=name;
            this.type=type;
        }
    }

    public static final class TypedRow {
        private final String table;
        private final List<String> columns;
        private final SqlParameter[] values;
        TypedRow(String table,List<String> columns,SqlParameter[] values) {
            this.table=table; this.columns=Collections.unmodifiableList(new ArrayList<>(columns));
            this.values=new SqlParameter[values.length];
            for(int i=0;i<values.length;i++)this.values[i]=cloneParameter(values[i]);
        }
        public String table(){return table;}
        public List<String> columnNames(){return columns;}
        public int size(){return values.length;}
        public SqlParameter parameter(int index){if(index<0||index>=values.length)throw new IndexOutOfBoundsException();return cloneParameter(values[index]);}
    }
    private final int expectedVersion;
    private int databaseVersion;
    private boolean legacy298Enabled;
    private final Map<String,SchemaSpec> specs=new LinkedHashMap<>();
    private final Map<String,RichSchemaSpec> richSpecs=new LinkedHashMap<>();
    private final Map<String,Boolean> seenSchema=new LinkedHashMap<>();
    private final Map<String,List<String>> activeColumns=new LinkedHashMap<>();
    private final Map<String,RichState> activeRich=new LinkedHashMap<>();
    private boolean versionSeen,failed,compactSchemaSeen,richSchemaSelected;
    private int statements,skipped,projected;
    public StrictLegacySqlProjection(int expectedVersion,SchemaSpec... supplied) {
        if(supplied==null||supplied.length==0||supplied.length>MAX_SPECS)throw new IllegalArgumentException("invalid spec count");
        this.expectedVersion=expectedVersion;
        for(SchemaSpec s:supplied){
            if(s==null||s.tableName==null||s.exactCreateSql==null)throw new IllegalArgumentException("invalid spec");
            if(!strictName(s.tableName))throw new IllegalArgumentException("invalid table name");
            if(s.exactCreateSql.isEmpty()||s.exactCreateSql.length()>MAX_SQL)throw new IllegalArgumentException("invalid schema text");
            List<String> cols=s.orderedColumns;
            if(cols==null||cols.isEmpty()||cols.size()>MAX_COLUMNS)throw new IllegalArgumentException("invalid column count");
            Map<String,Boolean> unique=new LinkedHashMap<>();
            for(String c:cols){if(!strictName(c))throw new IllegalArgumentException("invalid column");if(unique.put(key(c),Boolean.TRUE)!=null)throw new IllegalArgumentException("duplicate column");}
            if(s.alternateCreateSql!=null){
                if(s.alternateCreateSql.isEmpty()||s.alternateCreateSql.length()>MAX_SQL)throw new IllegalArgumentException("invalid alternate schema text");
                List<String> alt=s.alternateColumns;
                if(alt==null||alt.isEmpty()||alt.size()>MAX_COLUMNS)throw new IllegalArgumentException("invalid alternate column count");
                Map<String,Boolean> altUnique=new LinkedHashMap<>();
                for(String c:alt){if(!strictName(c))throw new IllegalArgumentException("invalid alternate column");if(altUnique.put(key(c),Boolean.TRUE)!=null)throw new IllegalArgumentException("duplicate alternate column");}
                if(s.alternateCreateSql.equals(s.exactCreateSql))throw new IllegalArgumentException("duplicate schema text");
            } else if(s.alternateColumns!=null) {
                throw new IllegalArgumentException("alternate columns without schema");
            }
            if(specs.put(key(s.tableName),s)!=null)throw new IllegalArgumentException("duplicate table");
        }
    }
    public StrictLegacySqlProjection enableRichLayout(RichSchemaSpec... supplied) {
        if(!richSpecs.isEmpty())throw new IllegalStateException("rich layout already enabled");
        if(versionSeen||failed||statements!=0||skipped!=0||projected!=0
                ||compactSchemaSeen||richSchemaSelected) {
            throw new IllegalStateException("rich layout after frames");
        }
        if(supplied==null||supplied.length==0||supplied.length>MAX_SPECS) {
            throw new IllegalArgumentException("invalid rich spec count");
        }
        Map<String,RichSchemaSpec> parsed=new LinkedHashMap<>();
        for(RichSchemaSpec s:supplied){
            if(s==null||s.tableName==null||s.projectedColumns==null
                    ||s.projectedColumns.isEmpty()
                    ||s.projectedColumns.size()>MAX_COLUMNS) {
                throw new IllegalArgumentException("invalid rich spec");
            }
            if(!strictName(s.tableName))throw new IllegalArgumentException("invalid rich table name");
            Map<String,Boolean> unique=new LinkedHashMap<>();
            for(String c:s.projectedColumns){
                if(!strictName(c))throw new IllegalArgumentException("invalid rich column");
                if(unique.put(key(c),Boolean.TRUE)!=null) {
                    throw new IllegalArgumentException("duplicate rich column");
                }
            }
            if(s.requiredTypes==null||s.requiredTypes.size()!=s.projectedColumns.size()) {
                throw new IllegalArgumentException("invalid rich type count");
            }
            for(String c:s.projectedColumns){
                String type=s.requiredTypes.get(c);
                if(type==null||normalizeType(type).isEmpty()) {
                    throw new IllegalArgumentException("invalid rich type");
                }
            }
            if(parsed.put(key(s.tableName),s)!=null) {
                throw new IllegalArgumentException("duplicate rich table");
            }
        }
        richSpecs.putAll(parsed);
        return this;
    }

    public TypedRow accept(BackupFrame frame)throws BackupException {
        if(failed)throw new BackupException("projection is terminal");
        try{return acceptImpl(frame);}catch(BackupException e){failed=true;throw e;}catch(RuntimeException e){failed=true;throw e;}
    }
    private TypedRow acceptImpl(BackupFrame frame)throws BackupException {
        if(frame==null)return null;
        if(frame.kind==BackupFrame.Kind.VERSION){
            if(versionSeen)throw new BackupException("duplicate version frame");
            if (frame.databaseVersion != expectedVersion && !(legacy298Enabled && frame.databaseVersion == 298)) {
                throw new BackupException.UnsupportedProfile("unexpected database version");
            }
            databaseVersion = frame.databaseVersion;
            versionSeen = true;
            return null;
        }
        if(frame.kind!=BackupFrame.Kind.STATEMENT||frame.statement==null)return null;
        String sql=frame.statement.sql;
        if(sql==null)throw new BackupException("missing statement text");
        statements++;
        if(statements>MAX_STATEMENTS)throw new BackupException("statement budget exceeded");
        if(sql.length()>MAX_SQL)throw new BackupException("statement too long");
        if(!versionSeen)throw new BackupException.UnsupportedProfile("statement before version frame");
        String text=sql.trim();
        if(text.isEmpty())throw new BackupException("empty statement");
        char first=text.charAt(0);
        if(first=='-'||first=='/'||first==';')throw new BackupException("comment or empty statement");
        String upper=text.toUpperCase(Locale.ROOT);
        if(upper.startsWith("CREATE"))return create(frame,text,upper,sql);
        if(upper.startsWith("INSERT"))return insert(frame,text,upper,sql);
        throw new BackupException("unsupported statement kind");
    }
    private TypedRow create(BackupFrame frame,String text,String upper,String sql)throws BackupException {
        String rest=text.substring(6).trim(),restUpper=rest.toUpperCase(Locale.ROOT);
        if(restUpper.startsWith("INDEX ")||restUpper.startsWith("UNIQUE INDEX ")||restUpper.startsWith("TRIGGER ")||restUpper.startsWith("TEMP TRIGGER ")||restUpper.startsWith("TEMPORARY TRIGGER ")){skipped++;return null;}
        if(!restUpper.startsWith("TABLE "))throw new BackupException("unsupported create form");
        String body=rest.substring(6).trim(),bodyUpper=body.toUpperCase(Locale.ROOT);
        if(bodyUpper.startsWith("IF NOT EXISTS "))body=body.substring(14).trim();
        Ident table=ident(body);if(table==null)throw new BackupException("malformed create identifier");
        SchemaSpec spec=specs.get(key(table.name));
        if(spec!=null){
            List<String> columns=spec.columnsForExactSql(sql);
            if(columns!=null){
                if(richSchemaSelected) {
                    throw new BackupException.UnsupportedProfile("mixed schema layouts");
                }
                if(seenSchema.get(key(spec.tableName))!=null) {
                    throw new BackupException("duplicate schema frame");
                }
                seenSchema.put(key(spec.tableName),Boolean.TRUE);
                activeColumns.put(key(spec.tableName),columns);
                compactSchemaSeen=true;
                return null;
            }
        }
        RichSchemaSpec rich=activeRichSpec(table.name);
        if(rich!=null)return createRich(body,rich);
        if(spec==null){skipped++;return null;}
        throw new BackupException.UnsupportedProfile("schema text mismatch");
    }
    private TypedRow insert(BackupFrame frame,String text,String upper,String sql)throws BackupException {
        String rest=text.substring(6).trim();
        if(!rest.toUpperCase(Locale.ROOT).startsWith("INTO "))throw new BackupException("unsupported insert form");
        String afterInto=rest.substring(5).trim();Ident table=ident(afterInto);
        if(table==null)throw new BackupException("malformed insert identifier");
        SchemaSpec spec=specs.get(key(table.name));
        RichSchemaSpec richSpec=activeRichSpec(table.name);
        if(spec==null&&richSpec==null){skipped++;return null;}
        if(hasComment(sql))throw new BackupException("comment in recognized insert");
        if(!table.plain)throw new BackupException("quoted insert identifier unsupported");
        List<String> columns=spec==null?null:activeColumns.get(key(spec.tableName));
        RichState richState=richSpec==null?null:activeRich.get(key(richSpec.tableName));
        if(columns!=null&&richState!=null) {
            throw new BackupException.UnsupportedProfile("ambiguous active schema");
        }
        if(columns==null&&richState==null)throw new BackupException("insert before schema frame");
        String tail=afterInto.substring(table.length).trim();
        if(!tail.toUpperCase(Locale.ROOT).startsWith("VALUES")) {
            throw new BackupException("unsupported insert form");
        }
        String list=tail.substring(6).trim();
        if(list.length()<2||list.charAt(0)!='('||list.charAt(list.length()-1)!=')') {
            throw new BackupException("unsupported insert form");
        }
        String inner=list.substring(1,list.length()-1).trim();int placeholders=0;
        if(!inner.isEmpty())for(String token:inner.split(",",-1)){
            if(!"?".equals(token.trim()))throw new BackupException("non-placeholder value in insert");
            placeholders++;
        }
        List<SqlParameter> params=frame.statement.parameters;
        int expected=columns!=null?columns.size():richState.declaredColumns;
        if(placeholders!=expected||params.size()!=expected) {
            throw new BackupException("arity mismatch");
        }
        if(columns!=null){
            SqlParameter[] values=new SqlParameter[expected];
            for(int i=0;i<expected;i++)values[i]=value(params.get(i));
            projected++;
            return new TypedRow(spec.tableName,columns,values);
        }
        int[] selected=richState.selectedIndexes;
        SqlParameter[] values=new SqlParameter[selected.length];
        for(int i=0;i<selected.length;i++)values[i]=selected[i]<0?null:value(params.get(selected[i]));
        projected++;
        return new TypedRow(richSpec.tableName,richSpec.projectedColumns,values);
    }

    private TypedRow createRich(String body,RichSchemaSpec spec)throws BackupException {
        if(compactSchemaSeen)throw new BackupException.UnsupportedProfile("mixed schema layouts");
        if(seenSchema.get(key(spec.tableName))!=null) {
            throw new BackupException("duplicate schema frame");
        }
        Ident table = ident(body);
        String columns = body.substring(table.length).trim();
        if (columns.isEmpty() || columns.charAt(0) != '(' || hasComment(columns)) {
            throw new BackupException.UnsupportedProfile("malformed table definition");
        }
        List<DeclaredColumn> declared=declaredColumnsRich(columns, 1);
        Map<String,Integer> positions=new LinkedHashMap<>();
        for(int i=0;i<declared.size();i++){
            DeclaredColumn column=declared.get(i);
            if(positions.put(key(column.name),i)!=null) {
                throw new BackupException.UnsupportedProfile("duplicate declared column");
            }
        }
        int[] selected=new int[spec.projectedColumns.size()];
        for(int i=0;i<selected.length;i++){
            String name=spec.projectedColumns.get(i);
            Integer position=positions.get(key(name));
            if(position==null) {
                if (name.equals(spec.optionalColumn)) {
                    selected[i]=-1;
                    continue;
                }
                throw new BackupException.UnsupportedProfile("missing required column: "+name);
            }
            String expected=normalizeType(spec.requiredTypes.get(name));
            String actual=declared.get(position).type;
            if(!expected.equals(actual)) {
                throw new BackupException.UnsupportedProfile("column type mismatch: "+name);
            }
            selected[i]=position;
        }
        seenSchema.put(key(spec.tableName),Boolean.TRUE);
        activeRich.put(key(spec.tableName),new RichState(declared.size(),selected));
        richSchemaSelected=true;
        return null;
    }

    // Narrow quoted/nested top-level split, matching LegacyPreview's existing DDL
    // splitter shape. No SQL is prepared or executed.
    static List<String> backupColumnNames(String ddl) throws BackupException {
        if (!ddl.startsWith("(")) throw new BackupException("Invalid legacy table definition");
        List<String> columns = new ArrayList<>();
        for (DeclaredColumn c : declaredColumnsRich(ddl, 1)) {
            String name = key(c.name);
            if (columns.contains(name)) throw new BackupException("Duplicate legacy column");
            columns.add(name);
        }
        return columns;
    }

    private static List<DeclaredColumn> declaredColumnsRich(String sql,int start)
            throws BackupException {
        List<DeclaredColumn> result=new ArrayList<>();
        int depth=0;char quote=0;int segment=start;
        for(int i=start;i<sql.length();i++){
            char c=sql.charAt(i);
            if(quote!=0){
                if(c==quote){
                    if(quote!=']'&&i+1<sql.length()&&sql.charAt(i+1)==quote)i++;
                    else quote=0;
                }
                continue;
            }
            if(c=='\''||c=='"'||c=='`')quote=c;
            else if(c=='[')quote=']';
            else if(c=='(')depth++;
            else if(c==')'){
                if(depth==0){
                    addDeclaredColumn(sql.substring(segment,i),result);
                    String suffix = sql.substring(i + 1).trim();
                    if (!suffix.isEmpty() && !suffix.equals(";")) {
                        throw new BackupException.UnsupportedProfile("unsupported table suffix");
                    }
                    return result;
                }
                depth--;
            }else if(depth==0&&c==','){
                addDeclaredColumn(sql.substring(segment,i),result);
                segment=i+1;
            }
        }
        throw new BackupException.UnsupportedProfile("incomplete table definition");
    }

    private static void addDeclaredColumn(String raw,List<DeclaredColumn> result)
            throws BackupException {
        String segment=raw.trim();
        if(segment.isEmpty())throw new BackupException.UnsupportedProfile("empty table definition");
        DeclaredColumn column=parseDeclaredColumn(segment);
        if(column!=null){
            if(result.size()>=MAX_COLUMNS) {
                throw new BackupException.UnsupportedProfile("too many declared columns");
            }
            result.add(column);
        }
    }

    private static DeclaredColumn parseDeclaredColumn(String segment)throws BackupException {
        int i=0;
        while(i<segment.length()&&Character.isWhitespace(segment.charAt(i)))i++;
        if(i>=segment.length())return null;
        char first=segment.charAt(i);
        boolean quoted=false;
        String name;
        if(first=='"'||first=='\''||first=='`'||first=='['){
            char close=first=='['?']':first;
            StringBuilder builder=new StringBuilder();
            i++;
            boolean closed=false;
            while(i<segment.length()){
                char c=segment.charAt(i++);
                if(c==close){
                    if(close!=']'&&i<segment.length()&&segment.charAt(i)==close){
                        builder.append(close);
                        i++;
                    }else{
                        closed=true;
                        break;
                    }
                }else{
                    builder.append(c);
                }
            }
            if(!closed)throw new BackupException.UnsupportedProfile("malformed column identifier");
            name=builder.toString();
            quoted=true;
        }else{
            int start=i;
            while(i<segment.length()&&!Character.isWhitespace(segment.charAt(i))
                    &&segment.charAt(i)!='('){
                i++;
            }
            name=segment.substring(start,i);
            if(name.isEmpty())throw new BackupException.UnsupportedProfile("missing column name");
        }
        String rest=segment.substring(i).trim();
        String upperName=name.toUpperCase(Locale.ROOT);
        String upperRest=rest.toUpperCase(Locale.ROOT);
        if(!quoted){
            if(upperName.equals("CONSTRAINT"))return null;
            if(upperName.equals("PRIMARY")&&upperRest.startsWith("KEY"))return null;
            if(upperName.equals("FOREIGN")&&upperRest.startsWith("KEY"))return null;
            if(upperName.equals("CHECK")&&upperRest.startsWith("("))return null;
            if(upperName.equals("UNIQUE")&&upperRest.startsWith("("))return null;
        }
        String type=firstType(rest);
        if (!strictName(name)) throw new BackupException.UnsupportedProfile("invalid column name");
        // SQLite permits untyped unused columns, including Signal’s sticker_pack_key.
        return new DeclaredColumn(name,type);
    }

    private static String firstType(String rest) {
        String value=rest.trim();
        if(value.isEmpty())return "";
        String first=firstWord(value.toUpperCase(Locale.ROOT));
        if(first.equals("PRIMARY")||first.equals("NOT")||first.equals("NULL")
                ||first.equals("UNIQUE")||first.equals("CHECK")||first.equals("DEFAULT")
                ||first.equals("COLLATE")||first.equals("REFERENCES")
                ||first.equals("GENERATED")||first.equals("AS")) {
            return "";
        }
        int i=0;
        while(i<value.length()&&!Character.isWhitespace(value.charAt(i))
                &&value.charAt(i)!='('){
            i++;
        }
        return normalizeType(value.substring(0,i));
    }

    private static String firstWord(String value) {
        int i=0;
        while(i<value.length()&&!Character.isWhitespace(value.charAt(i))
                &&value.charAt(i)!='('){
            i++;
        }
        return value.substring(0,i).toUpperCase(Locale.ROOT);
    }

    private static String normalizeType(String value) {
        if(value==null)return "";
        String type=value.trim().toUpperCase(Locale.ROOT);
        int open=type.indexOf('(');
        if(open>=0)type=type.substring(0,open).trim();
        return type;
    }

    boolean richSchemaSelected() { return richSchemaSelected; }

    void allowLegacy298() {
        if (versionSeen || statements != 0) throw new IllegalStateException("Projection already started");
        legacy298Enabled = true;
    }

    int databaseVersion() { return databaseVersion; }

    private RichSchemaSpec activeRichSpec(String name) {
        String table = key(name);
        if (table.equals("groups") && databaseVersion != 298) return null;
        return richSpecs.get(table);
    }
    public int statements(){return statements;}
    public int skipped(){return skipped;}
    public int projected(){return projected;}
    public boolean versionSeen(){return versionSeen;}
    static boolean hasComment(String sql){return sql.contains("--")||sql.contains("/*");}
    static SqlParameter cloneParameter(SqlParameter p){
        // An optional projection column can be absent from the declared legacy schema.
        if (p == null) return null;
        if(p.type==SqlParameter.Type.BLOB){Object v=p.value;return new SqlParameter(SqlParameter.Type.BLOB,v instanceof byte[]?((byte[])v).clone():null);}
        return new SqlParameter(p.type,p.value);
    }
    static SqlParameter value(SqlParameter p)throws BackupException {
        if(p==null||p.type==null)throw new BackupException("missing parameter");Object v=p.value;
        switch(p.type){
            case NULL:if(v!=null)throw new BackupException("invalid null parameter");return new SqlParameter(SqlParameter.Type.NULL,null);
            case STRING:if(!(v instanceof String))throw new BackupException("invalid string parameter");return new SqlParameter(SqlParameter.Type.STRING,v);
            case INTEGER:if(!(v instanceof Long))throw new BackupException("invalid integer parameter");return new SqlParameter(SqlParameter.Type.INTEGER,v);
            case DOUBLE:if(!(v instanceof Double))throw new BackupException("invalid double parameter");return new SqlParameter(SqlParameter.Type.DOUBLE,v);
            case BLOB:if(!(v instanceof byte[]))throw new BackupException("invalid blob parameter");return new SqlParameter(SqlParameter.Type.BLOB,((byte[])v).clone());
            default:throw new BackupException("unsupported parameter type");
        }
    }
    static String key(String name){return name.toLowerCase(Locale.ROOT);}
    static boolean strictName(String s){
        if(s==null||s.isEmpty()||s.length()>128)return false;char c=s.charAt(0);
        if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||c=='_'))return false;
        for(int i=1;i<s.length();i++){char d=s.charAt(i);if(!((d>='A'&&d<='Z')||(d>='a'&&d<='z')||(d>='0'&&d<='9')||d=='_'))return false;}
        return true;
    }
    static final class Ident {
        final String name;final boolean plain;final int length;
        Ident(String name,boolean plain,int length){this.name=name;this.plain=plain;this.length=length;}
    }
    static Ident ident(String s){
        if(s==null||s.isEmpty())return null;char c=s.charAt(0);
        if(c=='"'||c=='`'||c=='['){
            char close=c=='['?']':c;StringBuilder sb=new StringBuilder();
            for(int i=1;i<s.length();i++){char d=s.charAt(i);if(d==close){if(c!='['&&i+1<s.length()&&s.charAt(i+1)==close){sb.append(close);i++;continue;}return new Ident(sb.toString(),false,i+1);}sb.append(d);}
            return null;
        }
        if(!Character.isLetter(c)&&c!='_')return null;int i=0;
        while(i<s.length()){char d=s.charAt(i);if(Character.isLetterOrDigit(d)||d=='_'||d=='$')i++;else break;}
        return new Ident(s.substring(0,i),true,i);
    }
}
