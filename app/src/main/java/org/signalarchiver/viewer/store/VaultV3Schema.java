package org.signalarchiver.viewer.store;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import java.io.IOException;
import java.util.*;

final class VaultV3Schema {
  private static final String[] TABLES={"source_v3","chat_v3","logical_message_v3","conversation_origin_v3","origin_v3"};
  private static final String[] NAMES={"source_v3","chat_v3","logical_message_v3","conversation_origin_v3","origin_v3","origin_v3_message","origin_v3_candidate","logical_message_v3_chat","conversation_origin_v3_chat"};
  private static final Obj[] OBJECTS={
    new Obj("table","source_v3","source_v3","CREATE TABLE source_v3 (token TEXT PRIMARY KEY NOT NULL, identity_token TEXT NOT NULL UNIQUE, record_count INTEGER NOT NULL CHECK(record_count>=0), payload BLOB NOT NULL)"),
    new Obj("table","chat_v3","chat_v3","CREATE TABLE chat_v3 (token TEXT PRIMARY KEY NOT NULL, payload BLOB NOT NULL)"),
    new Obj("table","logical_message_v3","logical_message_v3","CREATE TABLE logical_message_v3 (token TEXT PRIMARY KEY NOT NULL, chat_token TEXT NOT NULL REFERENCES chat_v3(token), payload BLOB NOT NULL)"),
    new Obj("table","conversation_origin_v3","conversation_origin_v3","CREATE TABLE conversation_origin_v3 (source_token TEXT NOT NULL REFERENCES source_v3(token), local_key TEXT NOT NULL, chat_token TEXT NOT NULL REFERENCES chat_v3(token), payload BLOB NOT NULL, PRIMARY KEY(source_token,local_key))"),
    new Obj("table","origin_v3","origin_v3","CREATE TABLE origin_v3 (source_token TEXT NOT NULL REFERENCES source_v3(token), local_key TEXT NOT NULL, message_token TEXT NOT NULL REFERENCES logical_message_v3(token), candidate_token TEXT, payload BLOB NOT NULL, PRIMARY KEY(source_token,local_key))"),
    new Obj("index","origin_v3_message","origin_v3","CREATE INDEX origin_v3_message ON origin_v3(message_token)"),
    new Obj("index","origin_v3_candidate","origin_v3","CREATE INDEX origin_v3_candidate ON origin_v3(candidate_token)"),
    new Obj("index","logical_message_v3_chat","logical_message_v3","CREATE INDEX logical_message_v3_chat ON logical_message_v3(chat_token)"),
    new Obj("index","conversation_origin_v3_chat","conversation_origin_v3","CREATE INDEX conversation_origin_v3_chat ON conversation_origin_v3(chat_token)")
  };
  private static final Ix[] INDEXES={
    new Ix("source_v3","sqlite_autoindex_source_v3_1",true,"pk","token"),
    new Ix("source_v3","sqlite_autoindex_source_v3_2",true,"u","identity_token"),
    new Ix("chat_v3","sqlite_autoindex_chat_v3_1",true,"pk","token"),
    new Ix("logical_message_v3","sqlite_autoindex_logical_message_v3_1",true,"pk","token"),
    new Ix("logical_message_v3","logical_message_v3_chat",false,"c","chat_token"),
    new Ix("conversation_origin_v3","sqlite_autoindex_conversation_origin_v3_1",true,"pk","source_token","local_key"),
    new Ix("conversation_origin_v3","conversation_origin_v3_chat",false,"c","chat_token"),
    new Ix("origin_v3","sqlite_autoindex_origin_v3_1",true,"pk","source_token","local_key"),
    new Ix("origin_v3","origin_v3_message",false,"c","message_token"),
    new Ix("origin_v3","origin_v3_candidate",false,"c","candidate_token")
  };
  private VaultV3Schema(){}
  static void verifyAtV4(SQLiteDatabase db) throws IOException {
    if (db.getVersion() != 4) throw new IOException("Unsupported schema version");
    requireForeignKeys(db);
    verify(db);
  }
  static void migrate(SQLiteDatabase db,Runnable hook)throws IOException{
    int version=db.getVersion();if(version==3){requireForeignKeys(db);verify(db);return;}
    if(version!=2)throw new IOException("Unsupported schema version");
    if(db.inTransaction())throw new IOException("Migration requires no active transaction");requireForeignKeys(db);
    db.beginTransaction();try{
      if(db.getVersion()!=2)throw new IOException("Schema version changed");rejectPreexistingV3(db);
      for(Obj o:OBJECTS)db.execSQL(o.sql);verify(db);if(hook!=null)hook.run();db.setVersion(3);db.setTransactionSuccessful();
    }finally{db.endTransaction();}
  }
  private static void rejectPreexistingV3(SQLiteDatabase db)throws IOException{
    try(Cursor c=db.rawQuery("SELECT name FROM sqlite_master WHERE name IN (?,?,?,?,?,?,?,?,?)",NAMES)){
      if(c.moveToFirst())throw new IOException("Partial v3 schema in v2 database");
    }rejectV3Triggers(db);
  }
  private static void verify(SQLiteDatabase db)throws IOException{
    verifyObjects(db);rejectV3Triggers(db);verifyColumns(db);verifyIndexes(db);verifyForeignKeys(db);
    try(Cursor c=db.rawQuery("PRAGMA ignore_check_constraints",null)){
      if(!c.moveToFirst()||c.getInt(0)!=0)throw new IOException("SQLite CHECK constraints are disabled");
    }
  }
  private static void verifyObjects(SQLiteDatabase db)throws IOException{
    Set<String>found=new HashSet<>();
    try(Cursor c=db.rawQuery("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name IN (?,?,?,?,?,?,?,?,?)",NAMES)){
      while(c.moveToNext()){
        String name=c.getString(1);Obj expected=object(name);
        if(expected==null||!found.add(name)||!expected.type.equals(c.getString(0))||!expected.table.equals(c.getString(2))||!expected.sql.equals(c.getString(3)))throw new IOException("Unexpected v3 schema object");
      }
    }if(found.size()!=OBJECTS.length)throw new IOException("Incomplete v3 schema");
  }
  private static Obj object(String name){for(Obj o:OBJECTS)if(o.name.equals(name))return o;return null;}
  private static void rejectV3Triggers(SQLiteDatabase db)throws IOException{
    try(Cursor c=db.rawQuery("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN (?,?,?,?,?)",TABLES)){
      if(c.moveToFirst())throw new IOException("Unexpected trigger on v3 table");
    }
  }
  private static void verifyColumns(SQLiteDatabase db)throws IOException{
    columns(db,"source_v3",new Col("token","TEXT",1,1),new Col("identity_token","TEXT",1,0),new Col("record_count","INTEGER",1,0),new Col("payload","BLOB",1,0));
    columns(db,"chat_v3",new Col("token","TEXT",1,1),new Col("payload","BLOB",1,0));
    columns(db,"logical_message_v3",new Col("token","TEXT",1,1),new Col("chat_token","TEXT",1,0),new Col("payload","BLOB",1,0));
    columns(db,"conversation_origin_v3",new Col("source_token","TEXT",1,1),new Col("local_key","TEXT",1,2),new Col("chat_token","TEXT",1,0),new Col("payload","BLOB",1,0));
    columns(db,"origin_v3",new Col("source_token","TEXT",1,1),new Col("local_key","TEXT",1,2),new Col("message_token","TEXT",1,0),new Col("candidate_token","TEXT",0,0),new Col("payload","BLOB",1,0));
  }
  private static void columns(SQLiteDatabase db,String table,Col...expected)throws IOException{
    int i=0;try(Cursor c=db.rawQuery("PRAGMA table_info("+quote(table)+")",null)){
      while(c.moveToNext()){
        if(i>=expected.length)throw new IOException("Extra v3 column");Col e=expected[i];
        if(c.getInt(0)!=i||!e.name.equals(c.getString(1))||!e.type.equals(c.getString(2))||c.getInt(3)!=e.notNull||!c.isNull(4)||c.getInt(5)!=e.pk)throw new IOException("Unexpected v3 column definition");i++;
      }
    }if(i!=expected.length)throw new IOException("Missing v3 column");
  }
  private static void verifyIndexes(SQLiteDatabase db)throws IOException{
    for(String table:TABLES){
      int seen=0;try(Cursor c=db.rawQuery("PRAGMA index_list("+quote(table)+")",null)){
        while(c.moveToNext()){
          String name=c.getString(1);Ix e=index(table,name);
          if(e==null||c.getInt(2)!=(e.unique?1:0)||!e.origin.equals(c.getString(3))||c.getInt(4)!=0||!indexColumns(db,e.name).equals(Arrays.asList(e.columns)))throw new IOException("Unexpected v3 index");seen++;
        }
      }if(seen!=indexCount(table))throw new IOException("Missing v3 index or unique constraint");
    }
  }
  private static Ix index(String table,String name){for(Ix i:INDEXES)if(i.table.equals(table)&&i.name.equals(name))return i;return null;}
  private static int indexCount(String table){int n=0;for(Ix i:INDEXES)if(i.table.equals(table))n++;return n;}
  private static List<String>indexColumns(SQLiteDatabase db,String fixedName)throws IOException{
    List<String>result=new ArrayList<>();try(Cursor c=db.rawQuery("PRAGMA index_info("+quote(fixedName)+")",null)){
      while(c.moveToNext())result.add(c.getString(2));
    }return result;
  }
  private static void verifyForeignKeys(SQLiteDatabase db)throws IOException{
    foreignKeys(db,"source_v3");foreignKeys(db,"chat_v3");foreignKeys(db,"logical_message_v3",fk("chat_v3","chat_token","token"));
    foreignKeys(db,"conversation_origin_v3",fk("source_v3","source_token","token"),fk("chat_v3","chat_token","token"));
    foreignKeys(db,"origin_v3",fk("source_v3","source_token","token"),fk("logical_message_v3","message_token","token"));
    try(Cursor c=db.rawQuery("PRAGMA foreign_key_check",null)){if(c.moveToFirst())throw new IOException("V3 foreign-key check failed");}
  }
  private static void foreignKeys(SQLiteDatabase db,String table,String...expected)throws IOException{
    List<String>actual=new ArrayList<>();try(Cursor c=db.rawQuery("PRAGMA foreign_key_list("+quote(table)+")",null)){
      while(c.moveToNext())actual.add(fk(c.getString(2),c.getString(3),c.getString(4),c.getString(5),c.getString(6),c.getString(7)));
    }List<String>want=new ArrayList<>(Arrays.asList(expected));Collections.sort(actual);Collections.sort(want);if(!actual.equals(want))throw new IOException("Unexpected v3 foreign keys");
  }
  private static String fk(String table,String from,String to){return fk(table,from,to,"NO ACTION","NO ACTION","NONE");}
  private static String fk(String table,String from,String to,String update,String delete,String match){return table+"|"+from+"|"+to+"|"+update.toUpperCase(Locale.ROOT)+"|"+delete.toUpperCase(Locale.ROOT)+"|"+match.toUpperCase(Locale.ROOT);}
  private static void requireForeignKeys(SQLiteDatabase db)throws IOException{
    try(Cursor c=db.rawQuery("PRAGMA foreign_keys",null)){if(!c.moveToFirst()||c.getInt(0)!=1)throw new IOException("Foreign keys are disabled");}
  }
  private static String quote(String fixed){return "\""+fixed.replace("\"","\"\"")+"\"";}
  private static final class Obj{final String type,name,table,sql;Obj(String t,String n,String tb,String s){type=t;name=n;table=tb;sql=s;}}
  private static final class Col{final String name,type;final int notNull,pk;Col(String n,String t,int nn,int p){name=n;type=t;notNull=nn;pk=p;}}
  private static final class Ix{final String table,name,origin;final boolean unique;final String[]columns;Ix(String t,String n,boolean u,String o,String...c){table=t;name=n;unique=u;origin=o;columns=c;}}
}
